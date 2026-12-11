/**
 * Unit tests for src/main.ts: a whole run against a stubbed API.
 */
import { jest } from '@jest/globals'
import { stubApi } from '../__fixtures__/api.js'
import * as core from '../__fixtures__/core.js'

// Mocks should be declared before the module being tested is imported.
jest.unstable_mockModule('@actions/core', () => core)
const { run } = await import('../src/main.js')

const org = '/api/org/org-1'
const timing = { timeout: 1000, interval: 1, maxInterval: 1, settle: 0 }
const none = { critical: 0, high: 0, medium: 0, low: 0, none: 0 }

let inputs: Record<string, string>

/** Stubs a run whose analysis passes through these statuses to these counts. */
function stubRun(counts = none, statuses = ['started', 'completed']) {
  return stubApi({
    [`GET ${org}/projects`]: {
      body: {
        data: [{ id: 'p', url: 'https://github.com/acme/api' }],
        total_pages: 1
      }
    },
    [`GET ${org}/analyzers`]: {
      body: {
        data: [{ id: 'a', name: 'Default Analyzer', steps: [] }],
        total_pages: 1
      }
    },
    [`POST ${org}/projects/p/analyses`]: { status: 201, body: { id: 'an' } },
    [`GET ${org}/projects/p/analyses/an`]: statuses.map((status) => ({
      body: { data: { status } }
    })),
    [`GET ${org}/projects/p/analysis/an/vulnerabilities/stats`]: {
      body: {
        status_code: 200,
        data: Object.fromEntries(
          Object.entries(counts).map(([key, n]) => [`number_of_${key}`, n])
        )
      }
    }
  })
}

describe('main.ts', () => {
  const env = process.env

  beforeEach(() => {
    process.env = {
      ...env,
      CODECLARITY_URL: 'https://cc.test/api',
      CODECLARITY_ORG: 'org-1',
      CODECLARITY_TOKEN: 'test-token'
    }
    delete process.env.EMAIL
    delete process.env.PASSWORD
    inputs = {
      branch: 'main',
      serverUrl: 'https://github.com',
      projectName: 'acme/api',
      analyzerName: 'Default Analyzer',
      failOnCritical: 'false',
      failOnHigh: 'false',
      failOnMedium: 'false',
      failOnLow: 'false',
      failOnInfo: 'false'
    }
    // Like the real ones: an unknown input reads as empty, which no boolean is.
    core.getInput.mockImplementation((name) => inputs[name] ?? '')
    core.getBooleanInput.mockImplementation((name) => {
      const value = inputs[name] ?? ''
      if (/^(true|True|TRUE)$/.test(value)) return true
      if (/^(false|False|FALSE)$/.test(value)) return false
      throw new TypeError(`Not a boolean: ${name}`)
    })
  })

  afterEach(() => {
    process.env = env
    jest.restoreAllMocks()
  })

  it('reads the results only once the analysis has ended', async () => {
    const calls = stubRun()

    await run(timing)

    expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
      `GET ${org}/projects?page=0&entries_per_page=100`,
      `GET ${org}/analyzers?page=0&entries_per_page=100`,
      `POST ${org}/projects/p/analyses`,
      `GET ${org}/projects/p/analyses/an`,
      `GET ${org}/projects/p/analyses/an`,
      `GET ${org}/projects/p/analysis/an/vulnerabilities/stats?workspace=.`
    ])
  })

  it('sets the vulnerabilities output and masks the token', async () => {
    stubRun()

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning).not.toHaveBeenCalled()
    expect(core.setSecret).toHaveBeenCalledWith('test-token')
    expect(core.setOutput).toHaveBeenCalledWith(
      'vulnerabilities',
      expect.objectContaining({
        status_code: 200,
        data: expect.objectContaining({ number_of_critical: 0 })
      })
    )
  })

  it.each([
    ['critical', 'failOnCritical', 'critical'],
    ['high', 'failOnHigh', 'high'],
    ['medium', 'failOnMedium', 'medium'],
    ['low', 'failOnLow', 'low'],
    ['none', 'failOnInfo', 'info']
  ])('counts %s and fails on it only with %s', async (key, input, label) => {
    const message = `CodeClarity found 2 ${label} vulnerabilities`
    stubRun({ ...none, [key]: 2 })

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([[message]])

    core.warning.mockClear()
    inputs[input] = 'True'
    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([[message]])
    expect(core.warning).not.toHaveBeenCalled()
  })

  it('fails without results when the analysis fails', async () => {
    const calls = stubRun(none, ['started', 'failure'])

    await run(timing)

    expect(core.setFailed).toHaveBeenCalledWith('Analysis an ended as failure')
    expect(core.setOutput).not.toHaveBeenCalled()
    expect(calls.some((call) => call.path.includes('/stats'))).toBe(false)
  })

  it.each([
    ['failOnHigh', 'yes', 'Not a boolean: failOnHigh'],
    [
      'branch',
      'feat/a-branch-name-that-is-too-long',
      'the API stores at most 25'
    ]
  ])(
    'refuses a wrong %s before calling the API',
    async (name, value, error) => {
      const calls = stubRun()
      inputs[name] = value

      await run(timing)

      expect(calls).toHaveLength(0)
      expect(core.setFailed).toHaveBeenCalledWith(
        expect.stringContaining(error)
      )
    }
  )

  it('names the missing variables and the retired ones', async () => {
    const calls = stubRun()
    delete process.env.CODECLARITY_ORG
    delete process.env.CODECLARITY_TOKEN
    process.env.EMAIL = 'someone@example.com'

    await run(timing)

    expect(calls).toHaveLength(0)
    expect(core.setFailed).toHaveBeenCalledWith(
      'Missing environment variables: CODECLARITY_ORG, CODECLARITY_TOKEN. EMAIL, PASSWORD and DOMAIN are no longer used: sign in with an Organization token'
    )
  })
})
