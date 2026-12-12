#!/usr/bin/env node
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const readline = require('node:readline')
const { spawnSync } = require('node:child_process')

const ROOT = path.resolve(__dirname, '..')
const RECONCILE_CLI = path.join(ROOT, 'scripts', 'report-reconcile.cjs')
const {
  ensureFixture,
  alphaDecodedValue,
  alphaRawEntitySegment,
} = require('./generate-fixture.cjs')

const RUN_DIR = path.join(
  os.tmpdir(),
  'sax-report-reczz28k34hk0NY7',
  'acceptance'
)
const RESULT_PATH = path.join(__dirname, 'acceptance-result.json')
const TIMING_RUNS = Number(process.env.ACCEPT_TIMING_RUNS || 3)
const TIME_TARGET_MS = 600
const TIME_HARD_MS = 750
const RSS_TARGET_MB = 180
const RSS_HARD_MB = 256
const HEAP_CAP_MB = 220
const EXPECTED_ROWS = 180000

const gates = []
const evidence = { samples: [], outputHashes: {} }

function recordGate(name, pass, detail, severity = 'hard') {
  const gate = {
    name,
    pass: Boolean(pass),
    detail: String(detail || ''),
    severity,
  }
  gates.push(gate)
  console.log(
    `${pass ? 'PASS' : 'FAIL'}  [${severity}] ${name}  ${gate.detail}`
  )
}

function median(values) {
  const sorted = [...values].sort((left, right) => left - right)
  const middle = Math.floor(sorted.length / 2)
  return sorted.length % 2 ?
      sorted[middle]
    : (sorted[middle - 1] + sorted[middle]) / 2
}

function sha256File(file) {
  return crypto
    .createHash('sha256')
    .update(fs.readFileSync(file))
    .digest('hex')
}

async function readJsonl(file, visitor) {
  const input = fs.createReadStream(file, { encoding: 'utf8' })
  const lines = readline.createInterface({ input, crlfDelay: Infinity })
  let count = 0
  for await (const line of lines) {
    if (!line.trim()) continue
    count += 1
    await visitor(JSON.parse(line), count)
  }
  return count
}

const entityLexemes = new Map([
  ['&', '&amp;'],
  ['\u4e2d', '&#x4e2d;'],
  ['\u00a0', '&nbsp;'],
])

function preserveEntityEncoding(value) {
  return Array.from(value)
    .map(character => entityLexemes.get(character) || character)
    .join('')
}

async function inspectRows(file, oracle) {
  const columnCounts = new Map()
  const alphaPrefixes = Object.create(null)
  const inspection = {
    lines: 0,
    alpha: 0,
    alphaValueBad: 0,
    alphaRoundTripBad: 0,
    betaBad: 0,
    gammaBad: 0,
    unexpectedKeys: 0,
  }

  await readJsonl(file, row => {
    inspection.lines += 1
    const key = row.uri + '\u0000' + row.local
    columnCounts.set(key, (columnCounts.get(key) || 0) + 1)

    if (row.uri === oracle.constants.alphaNamespace && row.local === 't') {
      inspection.alpha += 1
      alphaPrefixes[row.prefix || ''] =
        (alphaPrefixes[row.prefix || ''] || 0) + 1
      const index = Number(row.id.slice(1))
      if (row.value !== alphaDecodedValue(index))
        inspection.alphaValueBad += 1
      if (
        preserveEntityEncoding(row.value) !== alphaRawEntitySegment(index)
      ) {
        inspection.alphaRoundTripBad += 1
      }
    } else if (
      row.uri === oracle.constants.betaNamespace &&
      row.local === 't'
    ) {
      const expected = /^beta-\d{5}-\d{5}A000$/.test(row.value)
      if (!expected) inspection.betaBad += 1
    } else if (
      row.uri === oracle.constants.gammaNamespace &&
      row.local === 't'
    ) {
      const expected = /^gamma-\d{5}-\d{5}A000$/.test(row.value)
      if (!expected) inspection.gammaBad += 1
    } else {
      inspection.unexpectedKeys += 1
    }
  })

  return { inspection, columnCounts, alphaPrefixes }
}

async function inspectUnbound(file, expectedCount) {
  const records = []
  await readJsonl(file, record => records.push(record))
  const badIds = records.filter(
    (record, index) => record.id !== 'v' + String(index).padStart(4, '0')
  )
  const badShape = records.filter(
    record =>
      record.prefix !== 'v' ||
      record.local !== 'alert' ||
      record.declared !== false
  )
  return {
    count: records.length,
    badIds: badIds.length,
    badShape: badShape.length,
  }
}

function runReconcile(
  mode,
  chunkBytes,
  runIndex,
  fixture,
  writeOutput = true
) {
  const tag = `${mode}-${runIndex}`
  const rowsOut =
    writeOutput ? path.join(RUN_DIR, `rows-${tag}.jsonl`) : null
  const unboundOut =
    writeOutput ? path.join(RUN_DIR, `unbound-${tag}.jsonl`) : null
  const metricsOut = path.join(RUN_DIR, `metrics-${tag}.json`)
  const args = [
    '--expose-gc',
    RECONCILE_CLI,
    '--input',
    fixture.xmlPath,
    '--metrics-out',
    metricsOut,
    '--position=false',
  ]
  if (writeOutput) {
    args.push('--rows-out', rowsOut, '--unbound-out', unboundOut)
  }
  if (chunkBytes) args.push('--chunk-bytes', String(chunkBytes))

  const env = { ...process.env }
  env.NODE_OPTIONS = [
    env.NODE_OPTIONS || '',
    `--max-old-space-size=${HEAP_CAP_MB}`,
  ]
    .filter(Boolean)
    .join(' ')

  const startedAt = Date.now()
  const result = spawnSync(process.execPath, args, {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    timeout: 120000,
    maxBuffer: 30 * 1024 * 1024,
  })
  const wallMs = Date.now() - startedAt

  let metrics = null
  try {
    metrics = JSON.parse(fs.readFileSync(metricsOut, 'utf8'))
  } catch (_) {
    const lastLine = String(result.stdout || '')
      .trim()
      .split('\n')
      .pop()
    try {
      metrics = JSON.parse(lastLine)
    } catch (_) {
      metrics = null
    }
  }

  const sample = {
    tag,
    mode,
    chunkBytes,
    kind: writeOutput ? 'functional' : 'timing',
    status: result.status,
    signal: result.signal,
    error: result.error && result.error.message,
    stderr: String(result.stderr || '').slice(-2000),
    wallMs,
    metrics,
    rowsOut,
    unboundOut,
  }
  evidence.samples.push(sample)
  return sample
}

function assertSampleMetrics(sample, oracle) {
  const metrics = sample.metrics
  if (!metrics) return 'metrics JSON missing'
  const columns = new Map(
    metrics.columns.map(column => [
      column.uri + '\0' + column.local,
      column.count,
    ])
  )
  const expected = oracle.constants
  const problems = []
  if (metrics.elementCount !== expected.tagElementCount)
    problems.push(`elements=${metrics.elementCount}`)
  if (metrics.rowsWritten !== EXPECTED_ROWS)
    problems.push(`rows=${metrics.rowsWritten}`)
  if (
    columns.get(expected.alphaNamespace + '\0t') !== expected.recordCount
  )
    problems.push('alpha count')
  if (columns.get(expected.betaNamespace + '\0t') !== expected.recordCount)
    problems.push('beta count')
  if (
    columns.get(expected.gammaNamespace + '\0t') !== expected.recordCount
  )
    problems.push('gamma count')
  if (metrics.cdata.sections !== expected.cdataCount)
    problems.push('cdata sections')
  if (metrics.cdata.chars !== expected.cdataChars)
    problems.push('cdata chars')
  if (metrics.cdata.sha256 !== oracle.cdataSha256)
    problems.push('cdata hash')
  if (metrics.unbound.errors !== expected.unboundCount)
    problems.push(`unbound errors=${metrics.unbound.errors}`)
  if (metrics.unbound.rows !== expected.unboundCount)
    problems.push(`unbound rows=${metrics.unbound.rows}`)
  if (metrics.unbound.otherErrors !== 0)
    problems.push(`other errors=${metrics.unbound.otherErrors}`)
  return problems.join('; ')
}

async function main() {
  fs.mkdirSync(RUN_DIR, { recursive: true })
  const oracle = ensureFixture()
  console.log(`[fixture] ${oracle.xmlPath}`)
  console.log(
    `[fixture] bytes=${oracle.bytes} MiB=${oracle.mib} cdataSha256=${oracle.cdataSha256}`
  )

  const functionalSamples = [
    runReconcile('whole', 0, 'functional', oracle, true),
    runReconcile('chunk64', 64 * 1024, 'functional', oracle, true),
  ]
  const timingSamples = []
  for (let run = 1; run <= TIMING_RUNS; run += 1) {
    timingSamples.push(
      runReconcile('whole', 0, `time-${run}`, oracle, false)
    )
    timingSamples.push(
      runReconcile('chunk64', 64 * 1024, `time-${run}`, oracle, false)
    )
  }
  const samples = [...functionalSamples, ...timingSamples]

  for (const sample of samples) {
    recordGate(
      `child ${sample.tag} exits cleanly under ${HEAP_CAP_MB}MB heap cap`,
      sample.status === 0 && !sample.error,
      `status=${sample.status} signal=${sample.signal || '-'} wall=${sample.wallMs}ms`
    )
    const problem = assertSampleMetrics(sample, oracle)
    recordGate(
      `metrics ${sample.tag} match exact fixture counts`,
      !problem,
      problem || 'all counts and hashes match'
    )
  }

  const wholeFirst = functionalSamples[0]
  const chunkFirst = functionalSamples[1]
  const wholeRows = await inspectRows(wholeFirst.rowsOut, oracle)
  const chunkRows = await inspectRows(chunkFirst.rowsOut, oracle)

  recordGate(
    'whole-file output has 180,000 namespace-qualified rows',
    wholeRows.inspection.lines === EXPECTED_ROWS &&
      wholeRows.inspection.alpha === 60000 &&
      wholeRows.inspection.alphaValueBad === 0 &&
      wholeRows.inspection.betaBad === 0 &&
      wholeRows.inspection.gammaBad === 0 &&
      wholeRows.inspection.unexpectedKeys === 0,
    JSON.stringify(wholeRows.inspection)
  )
  recordGate(
    '64KiB chunk output matches whole-file decoded values',
    chunkRows.inspection.lines === EXPECTED_ROWS &&
      chunkRows.inspection.alpha === 60000 &&
      chunkRows.inspection.alphaValueBad === 0 &&
      chunkRows.inspection.betaBad === 0 &&
      chunkRows.inspection.gammaBad === 0 &&
      chunkRows.inspection.unexpectedKeys === 0 &&
      JSON.stringify(chunkRows.columnCounts) ===
        JSON.stringify(wholeRows.columnCounts) &&
      JSON.stringify(chunkRows.alphaPrefixes) ===
        JSON.stringify(wholeRows.alphaPrefixes),
    JSON.stringify(chunkRows.inspection)
  )
  recordGate(
    '60,000 alpha records use URI grouping with 30,000 default and 30,000 prefixed spellings',
    wholeRows.alphaPrefixes[''] === 30000 &&
      wholeRows.alphaPrefixes.a === 30000 &&
      chunkRows.alphaPrefixes[''] === 30000 &&
      chunkRows.alphaPrefixes.a === 30000,
    `whole=${JSON.stringify(wholeRows.alphaPrefixes)} chunk=${JSON.stringify(chunkRows.alphaPrefixes)}`
  )
  recordGate(
    'all 60,000 entity records round-trip to the exact source entity bytes',
    wholeRows.inspection.alphaRoundTripBad === 0 &&
      chunkRows.inspection.alphaRoundTripBad === 0,
    `wholeBad=${wholeRows.inspection.alphaRoundTripBad} chunkBad=${chunkRows.inspection.alphaRoundTripBad}`
  )

  const wholeUnbound = await inspectUnbound(
    wholeFirst.unboundOut,
    oracle.constants.unboundCount
  )
  const chunkUnbound = await inspectUnbound(
    chunkFirst.unboundOut,
    oracle.constants.unboundCount
  )
  recordGate(
    '1,200 unbound v: nodes are written to an explicit report, zero silent drops',
    wholeUnbound.count === 1200 &&
      wholeUnbound.badIds === 0 &&
      wholeUnbound.badShape === 0 &&
      chunkUnbound.count === 1200 &&
      chunkUnbound.badIds === 0 &&
      chunkUnbound.badShape === 0,
    `whole=${JSON.stringify(wholeUnbound)} chunk=${JSON.stringify(chunkUnbound)}`
  )

  for (const sample of functionalSamples) {
    evidence.outputHashes[sample.tag] = {
      rows: sha256File(sample.rowsOut),
      unbound: sha256File(sample.unboundOut),
    }
  }
  const rowHashes = functionalSamples.map(
    sample => evidence.outputHashes[sample.tag].rows
  )
  const unboundHashes = functionalSamples.map(
    sample => evidence.outputHashes[sample.tag].unbound
  )
  recordGate(
    'Whole-file and 64KiB JSONL outputs are byte-identical',
    new Set(rowHashes).size === 1,
    `unique row hashes=${new Set(rowHashes).size}`
  )
  recordGate(
    'Whole-file and 64KiB unbound outputs are byte-identical',
    new Set(unboundHashes).size === 1,
    `unique unbound hashes=${new Set(unboundHashes).size}`
  )

  const signatureHashes = samples.map(
    sample => sample.metrics && sample.metrics.signatureSha256
  )
  recordGate(
    'canonical report signatures agree across runs and chunk sizes',
    new Set(signatureHashes).size === 1,
    signatureHashes[0] || 'missing'
  )

  const wholeTimes = timingSamples
    .filter(sample => sample.mode === 'whole')
    .map(sample => sample.metrics.parseMs)
  const chunkTimes = timingSamples
    .filter(sample => sample.mode === 'chunk64')
    .map(sample => sample.metrics.parseMs)
  const wholeMedian = median(wholeTimes)
  const chunkMedian = median(chunkTimes)
  const peakRss = Math.max(
    ...samples.map(sample => sample.metrics.peakRssMb)
  )
  const currentRssMax = Math.max(
    ...samples.map(sample => sample.metrics.rssMb)
  )

  evidence.timing = {
    wholeMs: wholeTimes,
    chunk64Ms: chunkTimes,
    wholeMedianMs: wholeMedian,
    chunk64MedianMs: chunkMedian,
  }
  evidence.memory = {
    peakRssMb: peakRss,
    currentRssMaxMb: currentRssMax,
    heapCapMb: HEAP_CAP_MB,
  }

  recordGate(
    `whole-file median <= ${TIME_TARGET_MS}ms target`,
    wholeMedian <= TIME_TARGET_MS,
    `median=${wholeMedian.toFixed(1)} samples=${wholeTimes.map(value => value.toFixed(1)).join(',')}`,
    'target'
  )
  recordGate(
    `64KiB chunks median <= ${TIME_TARGET_MS}ms target`,
    chunkMedian <= TIME_TARGET_MS,
    `median=${chunkMedian.toFixed(1)} samples=${chunkTimes.map(value => value.toFixed(1)).join(',')}`,
    'target'
  )
  recordGate(
    `whole-file median <= ${TIME_HARD_MS}ms hard limit`,
    wholeMedian <= TIME_HARD_MS,
    `median=${wholeMedian.toFixed(1)}`,
    'hard'
  )
  recordGate(
    `64KiB chunks median <= ${TIME_HARD_MS}ms hard limit`,
    chunkMedian <= TIME_HARD_MS,
    `median=${chunkMedian.toFixed(1)}`,
    'hard'
  )
  recordGate(
    `peak RSS <= ${RSS_TARGET_MB}MB target`,
    peakRss <= RSS_TARGET_MB,
    `maxVmHWM=${peakRss.toFixed(1)}MB currentMax=${currentRssMax.toFixed(1)}MB`,
    'target'
  )
  recordGate(
    `peak RSS < ${RSS_HARD_MB}MB machine cap`,
    peakRss < RSS_HARD_MB,
    `maxVmHWM=${peakRss.toFixed(1)}MB`,
    'hard'
  )

  const hardGates = gates.filter(gate => gate.severity === 'hard')
  const targetGates = gates.filter(gate => gate.severity === 'target')
  const passed = hardGates.every(gate => gate.pass)
  const targetPassed = targetGates.every(gate => gate.pass)
  const result = {
    uid: 'reczz28k34hk0NY7',
    finishedAt: new Date().toISOString(),
    passed,
    targetPassed,
    gates,
    evidence,
  }
  fs.writeFileSync(RESULT_PATH, JSON.stringify(result, null, 2) + '\n')
  console.log(`\n[result] ${RESULT_PATH}`)
  console.log(
    passed ?
      `ACCEPTANCE_PASS (targets=${targetPassed ? 'all pass' : 'some target gates below target'})`
    : 'ACCEPTANCE_FAIL'
  )
  process.exit(passed ? 0 : 1)
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error)
  const result = {
    passed: false,
    targetPassed: false,
    fatal: String((error && error.message) || error),
    gates,
    evidence,
  }
  try {
    fs.writeFileSync(RESULT_PATH, JSON.stringify(result, null, 2) + '\n')
  } catch (_) {}
  process.exit(1)
})
