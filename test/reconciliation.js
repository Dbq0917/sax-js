'use strict'

const assert = require('node:assert/strict')
const tap = require('tap')

const { reconcileReport } = require('../scripts/report-reconcile.cjs')

function run(xml, options = {}) {
  const rows = []
  const unbound = []
  const metrics = reconcileReport(xml, {
    chunkBytes: 0,
    position: false,
    onRow: row => rows.push(row),
    onUnbound: record => unbound.push(record),
    ...options,
  })
  return { metrics, rows, unbound }
}

tap.test('groups namespace records by expanded URI and local name', t => {
  const xml = [
    '<report xmlns="urn:root" xmlns:a="urn:report">',
    '<a:t id="prefixed"><a:value>prefixed &amp; value</a:value></a:t>',
    '<t xmlns="urn:report" id="default"><value>default &#x4e2d;&nbsp;</value></t>',
    '<one:t xmlns:one="urn:one" id="one"><one:value>one</one:value></one:t>',
    '<two:t xmlns:two="urn:two" id="two"><two:value>two</two:value></two:t>',
    '<three:t xmlns:three="urn:three" id="three"><three:value>three</three:value></three:t>',
    '</report>',
  ].join('')

  const { metrics, rows } = run(xml)
  const byKey = new Map(
    metrics.columns.map(column => [
      column.uri + '\0' + column.local,
      column,
    ])
  )

  assert.equal(metrics.rowsWritten, 5)
  assert.equal(byKey.get('urn:report\0t').count, 2)
  assert.deepEqual(byKey.get('urn:report\0t').prefixes, { a: 1, '': 1 })
  assert.equal(byKey.get('urn:one\0t').count, 1)
  assert.equal(byKey.get('urn:two\0t').count, 1)
  assert.equal(byKey.get('urn:three\0t').count, 1)
  assert.equal(rows[0].value, 'prefixed & value')
  assert.equal(rows[1].value, 'default \u4e2d\u00a0')
  assert.equal(metrics.unbound.errors, 0)
  assert.equal(metrics.unbound.rows, 0)
  t.end()
})

tap.test('decodes all three entity forms before signature input', t => {
  const xml =
    '<root><t id="x"><value>R00001&amp;&#x4e2d;&nbsp;end</value></t></root>'
  const { rows } = run(xml)
  assert.equal(rows[0].value, 'R00001&\u4e2d\u00a0end')
  t.end()
})

tap.test('collects CDATA sections and chunks independently', t => {
  const xml = [
    '<root>',
    '<note><![CDATA[first-内容]]></note>',
    '<note><![CDATA[second]]></note>',
    '<t id="x"><value>实体&amp;文本</value></t>',
    '</root>',
  ].join('')

  const whole = run(xml)
  const chunked = run(xml, { chunkBytes: 7 })

  assert.equal(whole.metrics.cdata.sections, 2)
  assert.equal(whole.metrics.cdata.chars, 14)
  assert.equal(chunked.metrics.cdata.sections, 2)
  assert.equal(chunked.metrics.cdata.chars, 14)
  assert.equal(chunked.metrics.cdata.sha256, whole.metrics.cdata.sha256)
  assert.equal(
    chunked.metrics.signatureSha256,
    whole.metrics.signatureSha256
  )
  assert.deepEqual(chunked.rows, whole.rows)
  t.end()
})

tap.test('reports unbound v prefixes explicitly and keeps parsing', t => {
  const xml = '<root><v:alert id="v0000"/><v:alert id="v0001"/></root>'
  const { metrics, unbound } = run(xml)

  assert.equal(metrics.unbound.errors, 2)
  assert.equal(metrics.unbound.rows, 2)
  assert.equal(metrics.diagnosticsCount, 2)
  assert.deepEqual(
    unbound.map(record => record.tagName),
    ['v:alert', 'v:alert']
  )
  assert.deepEqual(
    unbound.map(record => record.id),
    ['v0000', 'v0001']
  )
  assert.deepEqual(
    unbound.map(record => record.declared),
    [false, false]
  )
  t.end()
})

tap.test('treats a declared v prefix as a real namespace', t => {
  const xml =
    '<root xmlns:v="urn:declared"><v:item id="ok">value</v:item></root>'
  const { metrics, unbound } = run(xml)
  assert.equal(metrics.unbound.errors, 0)
  assert.equal(metrics.unbound.rows, 0)
  assert.deepEqual(unbound, [])
  t.end()
})

tap.test(
  '60,000 alternating namespace spellings stay in one URI column',
  t => {
    const parts = ['<root xmlns:a="urn:report">']
    for (let index = 0; index < 60000; index += 1) {
      const id = String(index).padStart(5, '0')
      if (index % 2 === 0) {
        parts.push(
          '<t xmlns="urn:report" id="a' +
            id +
            '"><value>R' +
            id +
            '&amp;&#x4e2d;&nbsp;</value></t>'
        )
      } else {
        parts.push(
          '<a:t id="a' +
            id +
            '"><a:value>R' +
            id +
            '&amp;&#x4e2d;&nbsp;</a:value></a:t>'
        )
      }
    }
    parts.push('</root>')
    const xml = parts.join('')
    const started = process.hrtime.bigint()
    const { metrics, rows } = run(xml, { chunkBytes: 65536 })
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6
    const column = metrics.columns.find(
      item => item.uri === 'urn:report' && item.local === 't'
    )

    assert.equal(metrics.rowsWritten, 60000)
    assert.equal(column.count, 60000)
    assert.deepEqual(column.prefixes, { '': 30000, a: 30000 })
    assert.equal(rows.length, 60000)
    assert.equal(rows[0].value, 'R00000&\u4e2d\u00a0')
    assert.equal(rows[59999].value, 'R59999&\u4e2d\u00a0')
    assert.ok(
      elapsedMs < 5000,
      'large regression should stay fast: ' + elapsedMs + 'ms'
    )
    t.end()
  }
)
