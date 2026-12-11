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
const inputs: Record<string, string> = {
  branch: 'main',
  serverUrl: 'https://github.com',
  projectName: 'acme/api',
  analyzerName: 'Default Analyzer',
  failOnCritical: 'true',
  failOnHigh: 'false'
}

/** Stubs an analysis that found this many critical and high vulnerabilities. */
function stubAnalysis(critical: number, high: number) {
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
    [`GET ${org}/projects/p/analyses/an`]: {
      body: { data: { status: 'completed' } }
    },
    [`GET ${org}/projects/p/analysis/an/vulnerabilities/stats`]: {
      body: {
        status_code: 200,
        data: {
          number_of_critical: critical,
          number_of_high: high,
          number_of_medium: 0,
          number_of_low: 0,
          number_of_none: 0
        }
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
    core.getInput.mockImplementation((name) => inputs[name] ?? '')
  })

  afterEach(() => {
    process.env = env
    jest.restoreAllMocks()
  })

  it('sets the vulnerabilities output and masks the token', async () => {
    stubAnalysis(0, 0)

    await run()

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.setSecret).toHaveBeenCalledWith('test-token')
    expect(core.setOutput).toHaveBeenCalledWith(
      'vulnerabilities',
      expect.objectContaining({
        status_code: 200,
        data: expect.objectContaining({ number_of_critical: 0 })
      })
    )
  })

  it('fails on a severity set to fail, and warns on the others', async () => {
    stubAnalysis(1, 2)

    await run()

    expect(core.setFailed).toHaveBeenCalledTimes(1)
    expect(core.setFailed).toHaveBeenCalledWith(
      'CodeClarity found 1 critical vulnerability'
    )
    expect(core.warning).toHaveBeenCalledWith(
      'CodeClarity found 2 high vulnerabilities'
    )
  })

  it('names the missing variables and the retired ones', async () => {
    const calls = stubAnalysis(0, 0)
    delete process.env.CODECLARITY_ORG
    delete process.env.CODECLARITY_TOKEN
    process.env.EMAIL = 'someone@example.com'

    await run()

    expect(calls).toHaveLength(0)
    expect(core.setFailed).toHaveBeenCalledWith(
      'Missing environment variables: CODECLARITY_ORG, CODECLARITY_TOKEN. EMAIL, PASSWORD and DOMAIN are no longer used: sign in with an Organization token'
    )
  })
})
