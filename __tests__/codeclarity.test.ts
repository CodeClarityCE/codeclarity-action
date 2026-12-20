/**
 * Unit tests for src/codeclarity.ts, against a stubbed API.
 */
import { jest } from '@jest/globals'
import { stubApi, UNREACHABLE } from '../__fixtures__/api.js'
import {
  assertBranchFits,
  getAnalyzer,
  getProject,
  getResult,
  startAnalysis,
  waitForAnalysis
} from '../src/codeclarity.js'

const connection = {
  url: 'https://cc.test/api/',
  organizationId: 'org-1',
  token: 'test-token'
}
const org = '/api/org/org-1'
const page = (data: unknown[], total_pages = 1) => ({
  body: { data, total_pages }
})

describe('codeclarity.ts', () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it('sends the Organization token as a bearer', async () => {
    const calls = stubApi({
      [`GET ${org}/analyzers`]: page([{ id: 'a', name: 'A', steps: [] }])
    })

    await getAnalyzer(connection, 'A')

    expect(calls[0].authorization).toBe('Bearer test-token')
  })

  it('picks the project of exactly that repository, on any page', async () => {
    const calls = stubApi({
      [`GET ${org}/projects`]: [
        page(
          [
            { id: 'upload', url: '' },
            { id: 'docs', url: 'https://github.com/acme/api-docs' }
          ],
          2
        ),
        page([{ id: 'api', url: 'https://github.com/Acme/api' }], 2)
      ]
    })

    await expect(
      getProject(connection, 'github.com', 'acme/api')
    ).resolves.toBe('api')
    expect(calls).toHaveLength(2)
  })

  it('accepts a server URL with a scheme', async () => {
    stubApi({
      [`GET ${org}/projects`]: page([
        { id: 'api', url: 'https://github.com/acme/api' }
      ])
    })

    await expect(
      getProject(connection, 'https://github.com', 'acme/api')
    ).resolves.toBe('api')
  })

  it('says to import a repository that has no project', async () => {
    stubApi({
      [`GET ${org}/projects`]: page([
        { id: 'docs', url: 'https://github.com/acme/api-docs' }
      ])
    })

    await expect(
      getProject(connection, 'github.com', 'acme/api')
    ).rejects.toThrow('Import the repository once in the CodeClarity web app')
  })

  it('names the analyzers when the wanted one is missing', async () => {
    stubApi({
      [`GET ${org}/analyzers`]: page([
        { id: 'a', name: 'Default Analyzer', steps: [] }
      ])
    })

    await expect(getAnalyzer(connection, 'Nope')).rejects.toThrow(
      'No analyzer "Nope"; the organization has "Default Analyzer"'
    )
  })

  it('configures every plugin of the analyzer that takes options', async () => {
    const calls = stubApi({
      [`POST ${org}/projects/p/analyses`]: { status: 201, body: { id: 'an' } }
    })
    const analyzer = {
      id: 'a',
      name: 'A',
      steps: [
        [
          { name: 'js-sbom', config: { branch: {} } },
          { name: 'php-sbom', config: { branch: {} } }
        ],
        [
          { name: 'vuln-finder', config: { vulnerabilityPolicy: {} } },
          { name: 'license-finder', config: { licensePolicy: {} } },
          { name: 'no-options', config: {} }
        ]
      ]
    }

    await expect(
      startAnalysis(connection, 'p', analyzer, 'main')
    ).resolves.toBe('an')

    const sbom = { branch: 'main', project: 'org-1/projects/p/main' }
    expect(calls[0].body).toEqual({
      analyzer_id: 'a',
      branch: 'main',
      config: {
        'js-sbom': sbom,
        'php-sbom': sbom,
        'license-finder': { licensePolicy: [] }
      }
    })
  })

  it('gives CodeQL the language it analyzes', async () => {
    const calls = stubApi({
      [`POST ${org}/projects/p/analyses`]: { status: 201, body: { id: 'an' } }
    })
    const analyzer = {
      id: 'a',
      name: 'With CodeQL',
      steps: [[{ name: 'codeql', config: { language: {} } }]]
    }

    await startAnalysis(connection, 'p', analyzer, 'main', 'ruby')

    expect(calls[0].body).toMatchObject({
      config: {
        codeql: { project: 'org-1/projects/p/main', language: 'ruby' }
      }
    })
  })

  it('refuses to start CodeQL without a language', async () => {
    const calls = stubApi({})
    const analyzer = {
      id: 'a',
      name: 'With CodeQL',
      steps: [[{ name: 'codeql', config: { language: {} } }]]
    }

    await expect(
      startAnalysis(connection, 'p', analyzer, 'main')
    ).rejects.toThrow(
      'The analyzer "With CodeQL" runs CodeQL: set the codeqlLanguage input, such as javascript-typescript'
    )
    expect(calls).toHaveLength(0)
  })

  it('explains a token without the analyze scope', async () => {
    stubApi({
      [`POST ${org}/projects/p/analyses`]: {
        status: 403,
        body: { error_message: 'Token scope too narrow' }
      }
    })

    await expect(
      startAnalysis(connection, 'p', { id: 'a', name: 'A', steps: [] }, 'main')
    ).rejects.toThrow(
      'Could not start the analysis: Token scope too narrow (HTTP 403). The Organization token needs the analyze scope'
    )
  })

  it('names the reason when the API cannot be reached', async () => {
    stubApi({ [`GET ${org}/analyzers`]: UNREACHABLE })

    await expect(getAnalyzer(connection, 'A')).rejects.toThrow(
      'Could not list analyzers: cannot reach https://cc.test/api/: connect ECONNREFUSED'
    )
  })

  it('points at CODECLARITY_URL when the answer is a web page', async () => {
    stubApi({ [`GET ${org}/analyzers`]: { body: '<!doctype html>' } })

    await expect(getAnalyzer(connection, 'A')).rejects.toThrow(
      "Check that CODECLARITY_URL is the API's address"
    )
  })

  it('picks the oldest of several projects of one repository', async () => {
    stubApi({
      [`GET ${org}/projects`]: page([
        { id: 'newest', url: 'https://github.com/acme/api' },
        { id: 'oldest', url: 'https://github.com/acme/api' },
        { id: 'other', url: 'https://github.com/acme/web' }
      ])
    })

    await expect(
      getProject(connection, 'github.com', 'acme/api')
    ).resolves.toBe('oldest')
  })

  it('refuses a branch name the API cannot store', () => {
    expect(() => assertBranchFits('a'.repeat(25))).not.toThrow()
    expect(() => assertBranchFits('a'.repeat(26))).toThrow(
      'its name has 26 characters, and the API stores at most 25'
    )
  })

  describe('waitForAnalysis', () => {
    const route = `GET ${org}/projects/p/analyses/an`
    const status = (value: string, failure_reason?: string) => ({
      body: { data: { status: value, failure_reason } }
    })
    const broken = { status: 502, body: {} }
    const ended = (exceptions_applied: boolean, value = 'completed') => ({
      body: { data: { status: value, exceptions_applied } }
    })
    const timing = {
      timeout: 1000,
      interval: 1,
      maxInterval: 2,
      exceptionsTimeout: 1000,
      exceptionsInterval: 1,
      settle: 0
    }
    const wait = (changes = {}) =>
      waitForAnalysis(connection, 'p', 'an', { ...timing, ...changes }).then(
        ({ notApplied }) => notApplied
      )

    it('waits until the analysis ends', async () => {
      const calls = stubApi({
        [route]: [status('requested'), status('started'), status('completed')]
      })

      await wait()

      expect(calls).toHaveLength(3)
    })

    // A settle wait this long would time the test out.
    const noSettle = { settle: 60_000 }

    it('waits until exceptions apply, without the fixed wait', async () => {
      const calls = stubApi({
        [route]: [status('started'), ended(false), ended(false), ended(true)]
      })

      await expect(wait(noSettle)).resolves.toBeUndefined()
      expect(calls).toHaveLength(4)
    })

    it('does not wait when exceptions already apply', async () => {
      const calls = stubApi({ [route]: ended(true) })

      await expect(wait(noSettle)).resolves.toBeUndefined()
      expect(calls).toHaveLength(1)
    })

    it('goes on without exceptions once their time is up', async () => {
      const calls = stubApi({ [route]: ended(false) })

      await expect(wait({ ...noSettle, exceptionsTimeout: 20 })).resolves.toBe(
        'Exceptions do not apply to analysis an yet'
      )
      expect(calls.length).toBeGreaterThan(1)
    })

    it('keeps waiting for exceptions after failures that may pass', async () => {
      const busy = [429, 408].map((code) => ({ status: code, body: {} }))
      const calls = stubApi({
        [route]: [
          ended(false),
          ...Array<typeof broken>(6).fill(broken),
          ...busy,
          UNREACHABLE,
          ended(true)
        ]
      })

      await expect(wait(noSettle)).resolves.toBeUndefined()
      expect(calls).toHaveLength(11)
    })

    it.each([401, 403, 404])(
      'stops waiting for exceptions at once on HTTP %i',
      async (code) => {
        const calls = stubApi({
          [route]: [ended(false), { status: code, body: {} }, ended(true)]
        })

        const reason = await wait(noSettle)

        expect(reason).toContain(
          `Could not read whether exceptions apply to analysis an: Could not read the analysis: HTTP ${code}`
        )
        expect(reason).not.toContain('test-token')
        expect(calls).toHaveLength(2)
      }
    )

    it('names the last failed check once the time for exceptions is up', async () => {
      stubApi({ [route]: [ended(false), broken] })

      await expect(
        wait({ ...noSettle, exceptionsTimeout: 20 })
      ).resolves.toContain('HTTP 502')
    })

    it('waits a fixed time when the API has no exceptions_applied', async () => {
      const calls = stubApi({ [route]: status('completed') })
      const start = performance.now()

      await expect(wait({ settle: 50 })).resolves.toBeUndefined()

      expect(performance.now() - start).toBeGreaterThanOrEqual(45)
      expect(calls).toHaveLength(1)
    })

    it('does not wait for exceptions after a failed analysis', async () => {
      const calls = stubApi({ [route]: ended(false, 'failure') })

      await expect(wait(noSettle)).rejects.toThrow(
        'Analysis an ended as failure'
      )
      expect(calls).toHaveLength(1)
    })

    it.each(['failure', 'failed', 'cancelled'])(
      'throws with the reason when it ends as %s',
      async (value) => {
        stubApi({ [route]: status(value, 'branch not found') })

        await expect(wait()).rejects.toThrow(
          `Analysis an ended as ${value}: branch not found`
        )
      }
    )

    it('throws when it takes too long', async () => {
      stubApi({ [route]: status('started') })

      await expect(wait({ timeout: 0 })).rejects.toThrow(
        'Analysis an is still started'
      )
    })

    it('goes on after server errors and lost connections', async () => {
      // Two runs of four failures: only failures in a row count.
      const four = [broken, UNREACHABLE, broken, UNREACHABLE]
      stubApi({
        [route]: [...four, status('started'), ...four, status('completed')]
      })

      await expect(wait()).resolves.toBeUndefined()
    })

    it('gives up after five failed checks in a row', async () => {
      const calls = stubApi({ [route]: broken })

      await expect(wait()).rejects.toThrow('HTTP 502')
      expect(calls).toHaveLength(5)
    })

    it('stops at once when the token is refused', async () => {
      const calls = stubApi({ [route]: { status: 401, body: {} } })

      await expect(wait()).rejects.toThrow('HTTP 401')
      expect(calls).toHaveLength(1)
    })
  })

  it('refuses a result without counts', async () => {
    stubApi({
      [`GET ${org}/projects/p/analysis/an/vulnerabilities/stats`]: {
        body: { data: {} }
      }
    })

    const { errors } = await getResult(connection, 'p', 'an', ['.'])

    expect(errors).toEqual([
      new Error('Could not read the results: unexpected answer')
    ])
  })
})
