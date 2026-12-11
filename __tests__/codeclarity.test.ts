/**
 * Unit tests for src/codeclarity.ts, against a stubbed API.
 */
import { jest } from '@jest/globals'
import { stubApi } from '../__fixtures__/api.js'
import {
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

  describe('waitForAnalysis', () => {
    const route = `GET ${org}/projects/p/analyses/an`
    const status = (value: string) => ({ body: { data: { status: value } } })

    it('waits until the analysis ends', async () => {
      const calls = stubApi({
        [route]: [status('requested'), status('started'), status('completed')]
      })

      await waitForAnalysis(connection, 'p', 'an', {
        timeoutMs: 1000,
        intervalMs: 1
      })

      expect(calls).toHaveLength(3)
    })

    it.each(['failed', 'cancelled'])('throws when it %s', async (value) => {
      stubApi({ [route]: status(value) })

      await expect(waitForAnalysis(connection, 'p', 'an')).rejects.toThrow(
        `Analysis an ${value}`
      )
    })

    it('throws when it takes too long', async () => {
      stubApi({ [route]: status('started') })

      await expect(
        waitForAnalysis(connection, 'p', 'an', { timeoutMs: 0, intervalMs: 1 })
      ).rejects.toThrow('Analysis an is still started')
    })
  })

  it('refuses a result without counts', async () => {
    stubApi({
      [`GET ${org}/projects/p/analysis/an/vulnerabilities/stats`]: {
        body: { data: {} }
      }
    })

    await expect(getResult(connection, 'p', 'an')).rejects.toThrow(
      'unexpected answer'
    )
  })
})
