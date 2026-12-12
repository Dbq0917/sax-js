#!/usr/bin/env node
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const sax = require('../lib/sax')

function peakRssMb() {
  try {
    const status = fs.readFileSync('/proc/self/status', 'utf8')
    const match = status.match(/VmHWM:\s+(\d+)\s+kB/)
    if (match) return Number(match[1]) / 1024
  } catch (_) {
    // /proc is unavailable on non-Linux platforms.
  }
  return process.memoryUsage().rss / 1048576
}

function parseArgs(argv) {
  const options = { chunkBytes: 0, position: false }
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]
    const inline = arg.match(/^--([^=]+)=(.*)$/)
    if (inline) {
      assignOption(options, inline[1], inline[2])
      continue
    }
    const name = arg.replace(/^--/, '')
    if (name === 'position') {
      options.position = true
    } else if (
      name === 'chunk-bytes' ||
      name === 'input' ||
      name === 'rows-out' ||
      name === 'unbound-out' ||
      name === 'metrics-out'
    ) {
      options[
        name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())
      ] = argv[++index]
    }
  }
  if (options.chunkBytes !== 0)
    options.chunkBytes = Number(options.chunkBytes)
  return options
}

function assignOption(options, name, value) {
  if (name === 'chunk-bytes') options.chunkBytes = Number(value)
  else if (name === 'position')
    options.position = value !== 'false' && value !== '0'
  else
    options[
      name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase())
    ] = value
}

function reconcileReport(xml, options = {}) {
  const chunkBytes = Number(options.chunkBytes || 0)
  const parser = sax.parser(options.strict !== false, {
    xmlns: true,
    position: options.position === true,
    ...(options.parserOptions || {}),
  })

  const columns = new Map()
  const rowStack = []
  const diagnostics = []
  const cdataHash = crypto.createHash('sha256')
  const signatureHash = crypto.createHash('sha256')

  let elementCount = 0
  let rowsWritten = 0
  let cdataSections = 0
  let cdataEvents = 0
  let cdataChars = 0
  let unboundErrors = 0
  let otherErrors = 0
  let unboundRowsWritten = 0
  let parseStarted = null

  function columnFor(uri, local) {
    const key = uri + '\u0000' + local
    let column = columns.get(key)
    if (!column) {
      column = { key, uri, local, count: 0, prefixes: Object.create(null) }
      columns.set(key, column)
    }
    return column
  }

  function writeUnbound(record) {
    unboundRowsWritten += 1
    if (typeof options.onUnbound === 'function') options.onUnbound(record)
  }

  function finishRow(row) {
    if (row.finished) return
    row.finished = true
    const column = columnFor(row.uri, row.local)
    column.count += 1
    const prefix = row.prefix || ''
    column.prefixes[prefix] = (column.prefixes[prefix] || 0) + 1
    signatureHash.update(
      [row.id == null ? '' : row.id, row.uri, row.prefix, row.value].join(
        '\u001f'
      )
    )
    signatureHash.update('\n')
    rowsWritten += 1
    if (typeof options.onRow === 'function') options.onRow(row, column)
  }

  parser.onopencdata = function () {
    cdataSections += 1
  }

  parser.oncdata = function (text) {
    cdataEvents += 1
    cdataChars += text.length
    cdataHash.update(text)
    const row = rowStack[rowStack.length - 1]
    if (row) row.cdata += text
  }

  parser.onopentag = function (tag) {
    elementCount += 1
    const idAttribute = tag.attributes && tag.attributes.id

    if (tag.local === 't') {
      const row = {
        tagName: tag.name,
        id: idAttribute ? idAttribute.value : null,
        prefix: tag.prefix || '',
        local: tag.local,
        uri: tag.uri || '',
        value: '',
        cdata: '',
        finished: false,
      }
      rowStack.push(row)
    }

    const hasPrefixBinding =
      Boolean(tag.prefix) && Boolean(tag.ns && tag.ns[tag.prefix])
    if (
      tag.prefix &&
      tag.prefix !== 'xmlns' &&
      !hasPrefixBinding &&
      tag.uri === tag.prefix
    ) {
      writeUnbound({
        tagName: tag.name,
        id: idAttribute ? idAttribute.value : null,
        prefix: tag.prefix,
        local: tag.local,
        uri: tag.uri,
        declared: false,
      })
    }
  }

  parser.onclosetag = function (tagName) {
    const row = rowStack[rowStack.length - 1]
    if (row && tagName === row.tagName) {
      rowStack.pop()
      finishRow(row)
    }
  }

  parser.ontext = function (text) {
    const row = rowStack[rowStack.length - 1]
    if (row) row.value += text
  }

  parser.onerror = function (error) {
    const message = String((error && error.message) || error)
    diagnostics.push(message.split('\n')[0])
    if (/Unbound namespace prefix/.test(message)) unboundErrors += 1
    else otherErrors += 1
    parser.resume()
  }

  parseStarted = process.hrtime.bigint()
  if (!chunkBytes) {
    parser.write(xml).close()
  } else {
    for (let offset = 0; offset < xml.length; offset += chunkBytes) {
      parser.write(
        xml.slice(offset, Math.min(xml.length, offset + chunkBytes))
      )
    }
    parser.close()
  }
  const parseMs = Number(process.hrtime.bigint() - parseStarted) / 1e6

  if (typeof global.gc === 'function') global.gc()
  const memory = process.memoryUsage()

  return {
    mode: chunkBytes ? 'chunk-' + chunkBytes : 'whole',
    parseMs: Number(parseMs.toFixed(3)),
    elementCount,
    rowsWritten,
    columns: Array.from(columns.values()).map(column => ({
      uri: column.uri,
      local: column.local,
      count: column.count,
      prefixes: { ...column.prefixes },
    })),
    cdata: {
      sections: cdataSections,
      events: cdataEvents,
      chars: cdataChars,
      sha256: cdataHash.digest('hex'),
    },
    unbound: {
      errors: unboundErrors,
      rows: unboundRowsWritten,
      otherErrors,
    },
    diagnosticsCount: diagnostics.length,
    diagnostics:
      options.includeDiagnostics ? diagnostics : diagnostics.slice(0, 20),
    signatureSha256: signatureHash.digest('hex'),
    rssMb: Number((memory.rss / 1048576).toFixed(2)),
    heapUsedMb: Number((memory.heapUsed / 1048576).toFixed(2)),
    peakRssMb: Number(peakRssMb().toFixed(2)),
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2))
  if (!options.input) throw new Error('--input is required')

  const xml = fs.readFileSync(options.input, 'utf8')
  const rowFd = options.rowsOut ? fs.openSync(options.rowsOut, 'w') : null
  const unboundFd =
    options.unboundOut ? fs.openSync(options.unboundOut, 'w') : null

  const metrics = reconcileReport(xml, {
    chunkBytes: options.chunkBytes,
    position: options.position,
    onRow(row) {
      if (rowFd !== null) fs.writeSync(rowFd, JSON.stringify(row) + '\n')
    },
    onUnbound(record) {
      if (unboundFd !== null)
        fs.writeSync(unboundFd, JSON.stringify(record) + '\n')
    },
  })

  if (rowFd !== null) fs.closeSync(rowFd)
  if (unboundFd !== null) fs.closeSync(unboundFd)

  const report = {
    ...metrics,
    input: options.input,
    inputChars: xml.length,
    inputBytes: Buffer.byteLength(xml, 'utf8'),
    rowsOut: options.rowsOut || null,
    unboundOut: options.unboundOut || null,
  }
  const json = JSON.stringify(report, null, 2)
  if (options.metricsOut) fs.writeFileSync(options.metricsOut, json + '\n')
  process.stdout.write(json + '\n')
}

module.exports = { reconcileReport, peakRssMb }

if (require.main === module) {
  main().catch(error => {
    console.error(error && error.stack ? error.stack : error)
    process.exitCode = 1
  })
}
