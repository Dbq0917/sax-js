#!/usr/bin/env node
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const UID = 'reczz28k34hk0NY7'
const FIXTURE_DIR = path.join(os.tmpdir(), 'sax-report-' + UID)
const XML_PATH = path.join(FIXTURE_DIR, 'report.xml')
const ORACLE_PATH = path.join(FIXTURE_DIR, 'oracle.json')

const ALPHA_NS = 'urn:report:alpha'
const BETA_NS = 'urn:report:beta'
const GAMMA_NS = 'urn:report:gamma'
const CDATA_NS = 'urn:report:cdata'

const RECORD_COUNT = 60000
const UNBOUND_COUNT = 1200
const CDATA_COUNT = 3000
const CDATA_TOTAL_CHARS = 47444
const TAG_ELEMENT_COUNT = 364202
const SIZE_TARGET_MIB = 11.65
const BETA_GAMMA_FILLER = 'A000'

function padId(index) {
  return String(index).padStart(5, '0')
}

function alphaRawEntitySegment(index) {
  return 'R' + padId(index) + '&amp;&#x4e2d;&nbsp;'
}

function alphaDecodedValue(index) {
  return 'R' + padId(index) + '&\u4e2d\u00a0'
}

function cdataLength(index) {
  const extraLongSections = CDATA_TOTAL_CHARS - CDATA_COUNT * 15
  return 15 + (index < extraLongSections ? 1 : 0)
}

function cdataContent(index, length) {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  let seed = (index * 31 + 17) >>> 0
  let content = ''
  while (content.length < length) {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0
    content += alphabet[seed % alphabet.length]
  }
  return content.slice(0, length)
}

function buildFixture() {
  const cdataContents = []
  const parts = [
    '<?xml version="1.0" encoding="utf-8"?>\n',
    '<report xmlns="urn:report" xmlns:a="' +
      ALPHA_NS +
      '" xmlns:b="' +
      BETA_NS +
      '" xmlns:c="' +
      GAMMA_NS +
      '" xmlns:cd="' +
      CDATA_NS +
      '">',
    '<reconciliation>',
  ]

  for (let index = 0; index < RECORD_COUNT; index += 1) {
    const id = padId(index)
    const alphaText = alphaRawEntitySegment(index)
    if (index % 2 === 0) {
      parts.push(
        '<t xmlns="' +
          ALPHA_NS +
          '" id="a' +
          id +
          '"><value>' +
          alphaText +
          '</value></t>'
      )
    } else {
      parts.push(
        '<a:t id="a' + id + '"><a:value>' + alphaText + '</a:value></a:t>'
      )
    }
    parts.push(
      '<b:t id="b' +
        id +
        '"><b:value>beta-' +
        id +
        '-' +
        id +
        BETA_GAMMA_FILLER +
        '</b:value></b:t>'
    )
    parts.push(
      '<c:t id="g' +
        id +
        '"><c:value>gamma-' +
        id +
        '-' +
        id +
        BETA_GAMMA_FILLER +
        '</c:value></c:t>'
    )
  }

  for (let index = 0; index < CDATA_COUNT; index += 1) {
    const content = cdataContent(index, cdataLength(index))
    cdataContents.push(content)
    parts.push(
      '<cd:note id="cd' +
        String(index).padStart(4, '0') +
        '"><![CDATA[' +
        content +
        ']]></cd:note>'
    )
  }

  for (let index = 0; index < UNBOUND_COUNT; index += 1) {
    parts.push('<v:alert id="v' + String(index).padStart(4, '0') + '"/>')
  }

  parts.push('</reconciliation></report>')
  const xml = parts.join('')
  const bytes = Buffer.byteLength(xml, 'utf8')
  const cdataConcat = cdataContents.join('')

  const oracle = {
    uid: UID,
    xmlPath: XML_PATH,
    oraclePath: ORACLE_PATH,
    bytes,
    mib: Number((bytes / 1048576).toFixed(4)),
    targetMib: SIZE_TARGET_MIB,
    constants: {
      recordCount: RECORD_COUNT,
      unboundCount: UNBOUND_COUNT,
      cdataCount: CDATA_COUNT,
      cdataChars: CDATA_TOTAL_CHARS,
      tagElementCount: TAG_ELEMENT_COUNT,
      alphaNamespace: ALPHA_NS,
      betaNamespace: BETA_NS,
      gammaNamespace: GAMMA_NS,
    },
    alpha: {
      defaultPrefixCount: RECORD_COUNT / 2,
      prefixedCount: RECORD_COUNT / 2,
      rawSegmentForIndex: alphaRawEntitySegment,
      decodedValueForIndex: alphaDecodedValue,
    },
    cdataSha256: crypto
      .createHash('sha256')
      .update(cdataConcat)
      .digest('hex'),
    cdataCharsActual: cdataConcat.length,
  }

  return { xml, oracle }
}

function ensureFixture() {
  fs.mkdirSync(FIXTURE_DIR, { recursive: true })
  const { xml, oracle } = buildFixture()
  fs.writeFileSync(XML_PATH, xml)
  fs.writeFileSync(ORACLE_PATH, JSON.stringify(oracle, null, 2) + '\n')
  return oracle
}

if (require.main === module) {
  const oracle = ensureFixture()
  process.stdout.write(
    JSON.stringify(
      {
        xmlPath: XML_PATH,
        oraclePath: ORACLE_PATH,
        bytes: oracle.bytes,
        mib: oracle.mib,
        cdataSha256: oracle.cdataSha256,
      },
      null,
      2
    ) + '\n'
  )
}

module.exports = {
  UID,
  FIXTURE_DIR,
  XML_PATH,
  ORACLE_PATH,
  buildFixture,
  ensureFixture,
  alphaRawEntitySegment,
  alphaDecodedValue,
}
