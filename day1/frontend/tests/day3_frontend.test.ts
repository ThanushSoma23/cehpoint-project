import assert from 'node:assert/strict'
import test from 'node:test'

import { buildUrl, getDailyReportDownloadUrl } from '../src/api/client.ts'
import {
  validateLoginIdentifier,
  validateRegistrationForm,
  validateRegistrationPassword,
} from '../src/utils/authValidation.ts'
import { formatDuration, formatUtcTimestamp, severityRank } from '../src/utils/format.ts'

test('buildUrl constructs clean query strings and skips empty parameters', () => {
  const url = buildUrl('/api/v1/cases', {
    page: 1,
    page_size: 20,
    status: 'ESCALATED',
    search: '',
    verdict: undefined,
  })
  assert.equal(url, '/api/v1/cases?page=1&page_size=20&status=ESCALATED')
})

test('getDailyReportDownloadUrl constructs PDF and HTML download links', () => {
  assert.equal(
    getDailyReportDownloadUrl('2026-12-09', 'pdf'),
    '/api/v1/reports/daily.pdf?date=2026-12-09&download=1',
  )
  assert.equal(
    getDailyReportDownloadUrl('2026-12-09', 'html'),
    '/api/v1/reports/daily.html?date=2026-12-09&download=1',
  )
})

test('format helpers normalize timestamps, durations, and severity ordering', () => {
  assert.equal(formatUtcTimestamp('2026-12-09T10:15:30.000Z'), '2026-12-09 10:15:30 UTC')
  assert.equal(
    formatDuration('2026-12-09T10:00:00Z', '2026-12-09T10:02:15Z'),
    '2m 15s',
  )
  assert.ok(severityRank('critical') < severityRank('high'))
  assert.ok(severityRank('high') < severityRank('medium'))
  assert.ok(severityRank('medium') < severityRank('low'))
})

test('auth validation supports email or username login and enforces strong registration rules', () => {
  assert.equal(validateLoginIdentifier('soc_analyst'), null)
  assert.equal(validateLoginIdentifier('maya.lin@company.com'), null)
  assert.notEqual(validateLoginIdentifier('a'), null)
  assert.notEqual(validateLoginIdentifier('bad@'), null)

  assert.notEqual(validateRegistrationPassword('short'), null)
  assert.notEqual(validateRegistrationPassword('alllowercase123!'), null)
  assert.notEqual(validateRegistrationPassword('ALLUPPERCASE123!'), null)
  assert.notEqual(validateRegistrationPassword('NoDigitsPresent!'), null)
  assert.notEqual(validateRegistrationPassword('NoSymbolsPresent123'), null)
  assert.equal(validateRegistrationPassword('SentinelDesk-RegPass-2026!'), null)

  assert.notEqual(
    validateRegistrationForm({
      fullName: 'Maya Lin',
      email: 'maya.lin@company.com',
      password: 'SentinelDesk-RegPass-2026!',
      confirmPassword: 'Different-Password-2026!',
    }),
    null,
  )
  assert.equal(
    validateRegistrationForm({
      fullName: 'Maya Lin',
      email: 'maya.lin@company.com',
      password: 'SentinelDesk-RegPass-2026!',
      confirmPassword: 'SentinelDesk-RegPass-2026!',
    }),
    null,
  )
})
