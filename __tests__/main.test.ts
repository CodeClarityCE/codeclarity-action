/**
 * Unit tests for src/main.ts: a whole run against a stubbed API.
 */
import { readFileSync } from 'node:fs'
import { jest } from '@jest/globals'
import { stubApi, type Answer } from '../__fixtures__/api.js'
import * as core from '../__fixtures__/core.js'

// Mocks should be declared before the module being tested is imported.
jest.unstable_mockModule('@actions/core', () => core)
const { run } = await import('../src/main.js')

const org = '/api/org/org-1'
const timing = {
  timeout: 1000,
  interval: 1,
  maxInterval: 1,
  exceptionsTimeout: 20,
  exceptionsInterval: 1,
  settle: 0
}
const none = { critical: 0, high: 0, medium: 0, low: 0, none: 0 }

/** The API's stats fields for these counts. */
const counts = (values: typeof none) =>
  Object.fromEntries(
    Object.entries(values).map(([key, n]) => [`number_of_${key}`, n])
  )

let inputs: Record<string, string>

/** One advisory, as the API answers it. */
const advisory = (name: string, version = '1.2.3', id = 'MAL-2026-1') => ({
  AdvisoryId: id,
  AffectedDependency: name,
  AffectedVersion: version,
  DirectDependency: true,
  Details: 'A long description'
})

const results = `GET ${org}/projects/p/analysis/an`

/** The route that reads a workspace's malicious packages. */
const maliciousRoute = (workspace: string) =>
  `${results}/vulnerabilities/malicious-packages?${new URLSearchParams({ workspace })}`

/**
 * Stubs a run whose analysis passes through these statuses to these counts and
 * this answer about malicious packages.
 */
function stubRun(
  counts = none,
  statuses = ['started', 'completed'],
  malicious: Answer = { body: { data: [] } },
  routes: Record<string, Answer> = {}
) {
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
    },
    [`GET ${org}/projects/p/analysis/an/vulnerabilities/malicious-packages`]:
      malicious,
    [`${results}/sbom/workspaces`]: { body: { data: { workspaces: ['.'] } } },
    ...routes
  })
}

/** Stubs a run that finds no vulnerabilities, only these advisories. */
const stubMalicious = (...advisories: unknown[]) =>
  stubRun(none, ['completed'], { body: { data: advisories } })

const noLockfile =
  'package.json has no lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml)'

/** Stubs a run whose analysis has these steps, as the API answers them. */
const stubSteps = (steps: unknown, counts = none) =>
  stubRun(counts, [], undefined, {
    [`GET ${org}/projects/p/analyses/an`]: {
      body: { data: { status: 'completed', steps } }
    }
  })

/** Stubs a run whose SBOM step skipped these folders. */
const stubSkipped = (folders: unknown[], counts = none) =>
  stubSteps(
    [
      [
        { Name: 'js-sbom', Result: { sbomKey: 'k', skipped_folders: folders } },
        { Name: 'php-sbom', Result: { skip_reason: 'does not apply' } }
      ],
      [{ Name: 'vuln-finder', Result: null }]
    ],
    counts
  )

/** Stubs a run without vulnerabilities, with an answer for each workspace. */
const stubWorkspaces = (
  answers: Record<string, Answer>,
  routes: Record<string, Answer> = {}
) =>
  stubRun(none, ['completed'], undefined, {
    [`${results}/sbom/workspaces`]: {
      body: { data: { workspaces: Object.keys(answers) } }
    },
    ...Object.fromEntries(
      Object.entries(answers).map(([name, answer]) => [
        maliciousRoute(name),
        answer
      ])
    ),
    ...routes
  })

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
      failOnInfo: 'false',
      failOnMalicious: 'true',
      allowSkippedFolders: 'false'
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
      `GET ${org}/analyzers?page=0&entries_per_page=100`,
      `GET ${org}/projects?page=0&entries_per_page=100`,
      `POST ${org}/projects/p/analyses`,
      `GET ${org}/projects/p/analyses/an`,
      `GET ${org}/projects/p/analyses/an`,
      `${results}/sbom/workspaces`,
      `GET ${org}/projects/p/analysis/an/vulnerabilities/stats?workspace=.`,
      `GET ${org}/projects/p/analysis/an/vulnerabilities/malicious-packages?workspace=.`
    ])
  })

  it('warns and still reads the results when exceptions do not apply in time', async () => {
    stubRun({ ...none, high: 1 }, [], undefined, {
      [`GET ${org}/projects/p/analyses/an`]: {
        body: { data: { status: 'completed', exceptions_applied: false } }
      }
    })

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([
      [
        'Exceptions do not apply to analysis an yet. Excepted vulnerabilities may still be counted'
      ],
      ['CodeClarity found 1 high vulnerability']
    ])
    expect(core.setOutput).toHaveBeenCalledWith(
      'vulnerabilities',
      expect.anything()
    )
  })

  it('fails with the real error when the token is refused during the wait', async () => {
    const refused = { status: 401, body: {} }
    const calls = stubRun(none, [], undefined, {
      [`GET ${org}/projects/p/analyses/an`]: [
        { body: { data: { status: 'completed', exceptions_applied: false } } },
        refused
      ],
      [`${results}/vulnerabilities/stats`]: refused,
      [`${results}/sbom/workspaces`]: refused
    })

    await run(timing)

    expect(
      calls.filter((call) => call.path.endsWith('/analyses/an'))
    ).toHaveLength(2)
    expect(core.warning.mock.calls).toEqual([
      [expect.stringContaining('HTTP 401')]
    ])
    expect(core.setFailed).toHaveBeenCalledWith(
      expect.stringContaining('Could not read the workspaces: HTTP 401')
    )
  })

  it('sets the vulnerabilities output and masks the token', async () => {
    stubRun()

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning).not.toHaveBeenCalled()
    expect(core.setSecret).toHaveBeenCalledWith('test-token')
    expect(core.setOutput).toHaveBeenCalledWith('vulnerabilities', {
      data: { ...counts(none) },
      workspaces: { '.': { ...counts(none) } }
    })
  })

  it('adds up the counts of every workspace', async () => {
    stubWorkspaces(
      {
        '.': { body: { data: [] } },
        'packages/web': { body: { data: [] } }
      },
      {
        [`${results}/vulnerabilities/stats?workspace=.`]: {
          body: { data: counts({ ...none, critical: 1, high: 2 }) }
        },
        [`${results}/vulnerabilities/stats?workspace=packages%2Fweb`]: {
          body: { data: counts({ ...none, critical: 1, low: 3 }) }
        }
      }
    )
    inputs.failOnCritical = 'true'

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 2 critical vulnerabilities']
    ])
    expect(core.info).toHaveBeenCalledWith(
      'Workspace .: 1 critical, 2 high, 0 medium, 0 low, 0 info'
    )
    expect(core.info).toHaveBeenCalledWith(
      'Workspace packages/web: 1 critical, 0 high, 0 medium, 3 low, 0 info'
    )
    expect(core.setOutput).toHaveBeenCalledWith(
      'vulnerabilities',
      expect.objectContaining({
        data: counts({ ...none, critical: 2, high: 2, low: 3 })
      })
    )
  })

  it('reports the other workspaces when one cannot be read', async () => {
    const workspaces = { body: { data: [] } }
    stubWorkspaces(
      { '.': workspaces, 'packages/a': workspaces, 'packages/b': workspaces },
      {
        [`${results}/vulnerabilities/stats?workspace=.`]: {
          body: { data: counts({ ...none, critical: 3 }) }
        },
        [`${results}/vulnerabilities/stats?workspace=packages%2Fa`]: {
          status: 500,
          body: {}
        },
        [`${results}/vulnerabilities/stats?workspace=packages%2Fb`]: {
          body: { data: counts({ ...none, critical: 1 }) }
        }
      }
    )

    await run(timing)

    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 4 critical vulnerabilities'],
      ['The vulnerability counts are incomplete: 1 workspace could not be read']
    ])
    expect(core.setFailed.mock.calls).toEqual([
      ['Could not read the results of workspace packages/a: HTTP 500']
    ])
    expect(core.setOutput).toHaveBeenCalledWith('vulnerabilities', {
      data: counts({ ...none, critical: 4 }),
      workspaces: {
        '.': counts({ ...none, critical: 3 }),
        'packages/b': counts({ ...none, critical: 1 })
      }
    })
  })

  it('sets no output when the workspaces it could read have none', async () => {
    stubWorkspaces(
      { '.': { body: { data: [] } }, api: { body: { data: [] } } },
      {
        [`${results}/vulnerabilities/stats?workspace=api`]: {
          status: 500,
          body: {}
        }
      }
    )

    await run(timing)

    expect(core.setFailed).toHaveBeenCalled()
    expect(core.setOutput).not.toHaveBeenCalledWith(
      'vulnerabilities',
      expect.anything()
    )
  })

  it('keeps all the stats of one workspace and adds up only counts', async () => {
    const stats = {
      ...counts({ ...none, low: 1 }),
      number_of_vulnerabilities: 1,
      number_of_critical_diff: -1,
      graded_number_of_high: 2,
      mean_severity: 3.5,
      hidden_counts: { retired: 1 }
    }
    const answer = { body: { data: stats } }
    stubRun(none, ['completed'], undefined, {
      [`${results}/vulnerabilities/stats`]: answer
    })

    await run(timing)

    expect(core.setOutput).toHaveBeenCalledWith('vulnerabilities', {
      data: stats,
      workspaces: { '.': counts({ ...none, low: 1 }) }
    })

    core.setOutput.mockClear()
    stubWorkspaces(
      { '.': { body: { data: [] } }, api: { body: { data: [] } } },
      { [`${results}/vulnerabilities/stats`]: answer }
    )
    await run(timing)

    expect(core.setOutput).toHaveBeenCalledWith(
      'vulnerabilities',
      expect.objectContaining({
        data: {
          ...counts({ ...none, low: 2 }),
          number_of_vulnerabilities: 2,
          number_of_critical_diff: -2,
          graded_number_of_high: 4
        }
      })
    )
  })

  it('tries the workspaces again after a server error', async () => {
    stubRun({ ...none, critical: 1 }, ['completed'], undefined, {
      [`${results}/sbom/workspaces`]: [
        { status: 502, body: {} },
        { body: { data: { workspaces: ['.'] } } }
      ]
    })

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 1 critical vulnerability']
    ])
  })

  it('fails after five failed reads of the workspaces', async () => {
    const calls = stubRun(none, ['completed'], undefined, {
      [`${results}/sbom/workspaces`]: { status: 502, body: {} }
    })

    await run(timing)

    expect(
      calls.filter((call) => call.path.endsWith('/sbom/workspaces'))
    ).toHaveLength(5)
    expect(core.setFailed.mock.calls).toEqual([
      ['Could not read the workspaces: HTTP 502']
    ])
  })

  it('reads an analysis without a root workspace', async () => {
    stubWorkspaces(
      { api: { body: { data: [] } } },
      {
        [`${results}/vulnerabilities/stats?workspace=api`]: {
          body: { data: counts(none) }
        }
      }
    )

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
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

  it('passes and sets an empty output without malicious packages', async () => {
    stubMalicious()

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning).not.toHaveBeenCalled()
    expect(core.setOutput).toHaveBeenCalledWith('maliciousPackages', [])
  })

  it('names a malicious package and fails on it', async () => {
    stubMalicious(advisory('@evil/pkg'))

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: @evil/pkg@1.2.3 (MAL-2026-1)'
    )
    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 1 known malicious package']
    ])
    expect(core.setOutput).toHaveBeenCalledWith('maliciousPackages', [
      {
        AdvisoryId: 'MAL-2026-1',
        AffectedDependency: '@evil/pkg',
        AffectedVersion: '1.2.3',
        DirectDependency: true
      }
    ])
  })

  it('only warns about malicious packages without failOnMalicious', async () => {
    stubMalicious(advisory('evil'))
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: evil@1.2.3 (MAL-2026-1)'
    )
    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 1 known malicious package']
    ])
  })

  it('counts a package version with two advisories once', async () => {
    stubMalicious(
      advisory('evil', '1.0.0', 'MAL-2026-1'),
      advisory('evil', '1.0.0', 'MAL-2026-2'),
      advisory('evil', '2.0.0', 'MAL-2026-2')
    )

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 2 known malicious packages']
    ])
  })

  it('fails on a malicious package outside the root workspace', async () => {
    stubWorkspaces({
      '.': { body: { data: [] } },
      'packages/a&b/composer.json': { body: { data: [advisory('nested')] } }
    })

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: nested@1.2.3 (MAL-2026-1)'
    )
    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 1 known malicious package']
    ])
  })

  it('merges workspaces, direct if any workspace says so', async () => {
    const entry = (name: string, DirectDependency: boolean) => ({
      ...advisory(name),
      DirectDependency
    })
    stubWorkspaces({
      '.': { body: { data: [entry('evil', false), entry('bad', true)] } },
      'packages/a': { body: { data: [entry('evil', true)] } },
      'packages/b': {
        body: { data: [entry('evil', false), entry('bad', false)] }
      }
    })

    await run(timing)

    const merged = (name: string) => ({
      AdvisoryId: 'MAL-2026-1',
      AffectedDependency: name,
      AffectedVersion: '1.2.3',
      DirectDependency: true
    })
    expect(core.setOutput).toHaveBeenCalledWith('maliciousPackages', [
      merged('evil'),
      merged('bad')
    ])
    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 2 known malicious packages']
    ])
  })

  it('reports what it found when some workspaces cannot be read', async () => {
    stubWorkspaces({
      'packages/a': { body: { data: [advisory('evil')] } },
      '../b\n::error::x': { status: 500, body: {} },
      'packages/c': { body: { data: null } },
      'packages/d': { body: { data: [advisory('late')] } }
    })
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      [
        'Could not read the malicious packages of workspace ../b?::error::x: HTTP 500'
      ],
      [
        'Could not read the malicious packages of workspace packages/c: unexpected answer'
      ]
    ])
    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 2 known malicious packages'],
      [
        'The list of malicious packages is incomplete: 2 workspaces could not be read'
      ]
    ])
    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: late@1.2.3 (MAL-2026-1)'
    )
    expect(core.setOutput).toHaveBeenCalledWith('maliciousPackages', [
      expect.objectContaining({ AffectedDependency: 'evil' }),
      expect.objectContaining({ AffectedDependency: 'late' })
    ])
  })

  it('sets no empty output when a workspace cannot be read', async () => {
    stubWorkspaces({
      '.': { body: { data: [] } },
      'packages/a': { status: 500, body: {} }
    })
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.setFailed).toHaveBeenCalledTimes(1)
    expect(core.warning.mock.calls).toEqual([
      [
        'The list of malicious packages is incomplete: 1 workspace could not be read'
      ]
    ])
    expect(core.setOutput).not.toHaveBeenCalledWith(
      'maliciousPackages',
      expect.anything()
    )
  })

  it.each([
    ['a server error', { status: 500, body: {} }],
    ['an answer without a list', { body: { data: {} } }],
    ['an empty list', { body: { data: { workspaces: [] } } }]
  ])('fails on %s about the workspaces', async (_, answer) => {
    stubRun(none, ['completed'], undefined, {
      [`${results}/sbom/workspaces`]: answer
    })
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      [expect.stringContaining('Could not read the workspaces')]
    ])
  })

  it('names malicious packages when the stats cannot be read', async () => {
    stubWorkspaces(
      { default: { body: { data: [advisory('evil')] } } },
      {
        [`${results}/vulnerabilities/stats`]: {
          status: 404,
          body: { error_message: 'Unknown workspace' }
        }
      }
    )
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      ['Could not read the results: Unknown workspace (HTTP 404)']
    ])
    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: evil@1.2.3 (MAL-2026-1)'
    )
    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 1 known malicious package']
    ])
  })

  it('keeps workflow commands in a package name out of the log', async () => {
    stubMalicious(
      advisory('a\r\n::stop-commands::x', '1\u2028##[add-mask]y', '\u001b[2K')
    )

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      'Known malicious package: a??::stop-commands::x@1????add-mask?y (??2K)'
    )
  })

  it.each([
    ['a server error', { status: 500, body: { error_message: 'No result' } }],
    ['an answer without a list', { body: { data: null } }]
  ])(
    'fails on %s about malicious packages, even without failOnMalicious',
    async (_, answer) => {
      stubRun({ ...none, high: 1 }, ['completed'], answer)
      inputs.failOnMalicious = 'false'

      await run(timing)

      expect(core.setFailed).toHaveBeenCalledTimes(1)
      expect(core.setFailed).toHaveBeenCalledWith(
        expect.stringContaining('Could not read the malicious packages')
      )
      // The severities were read, so they are still reported.
      expect(core.warning).toHaveBeenCalledWith(
        'CodeClarity found 1 high vulnerability'
      )
      expect(core.setOutput).not.toHaveBeenCalledWith(
        'maliciousPackages',
        expect.anything()
      )
    }
  )

  it.each([
    'failOnCritical',
    'failOnHigh',
    'failOnMedium',
    'failOnLow',
    'failOnInfo',
    'failOnMalicious'
  ])('turns %s on by default in action.yml', (name) => {
    const action = readFileSync('action.yml', 'utf8')
    const input = new RegExp(`^  ${name}:\\n((?:    .*\\n)+)`, 'm').exec(action)

    expect(input?.[1]).toMatch(/^ {4}default: 'true'$/m)
  })

  it.each([
    'failOnCritical',
    'failOnHigh',
    'failOnMedium',
    'failOnLow',
    'failOnInfo',
    'failOnMalicious'
  ])('fails on a skipped folder with only %s', async (name) => {
    stubSkipped([{ path: 'examples/demo', reason: noLockfile }])
    inputs.failOnMalicious = 'false'
    inputs[name] = 'true'

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      `Skipped folder: examples/demo: ${noLockfile}`
    )
    expect(core.setFailed.mock.calls).toEqual([
      [
        'The analysis is incomplete: 1 folder was skipped. Set allowSkippedFolders to true to accept that'
      ]
    ])
    expect(core.warning).not.toHaveBeenCalled()
  })

  it('only warns about a skipped folder when no failOn input is on', async () => {
    stubSkipped([{ path: 'examples/demo', reason: noLockfile }])
    inputs.failOnMalicious = 'false'

    await run(timing)

    expect(core.info).toHaveBeenCalledWith(
      `Skipped folder: examples/demo: ${noLockfile}`
    )
    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([
      ['The analysis is incomplete: 1 folder was skipped']
    ])
  })

  it('accepts skipped folders with allowSkippedFolders and keeps the thresholds', async () => {
    stubSkipped([{ path: 'examples/demo', reason: noLockfile }], {
      ...none,
      high: 1
    })
    inputs.failOnHigh = 'true'
    inputs.allowSkippedFolders = 'true'

    await run(timing)

    expect(core.setFailed.mock.calls).toEqual([
      ['CodeClarity found 1 high vulnerability']
    ])
    expect(core.warning.mock.calls).toEqual([
      ['The analysis is incomplete: 1 folder was skipped']
    ])
  })

  it('reports the vulnerabilities and sets the outputs before it fails on skipped folders', async () => {
    stubSkipped([{ path: 'examples/demo', reason: noLockfile }], {
      ...none,
      high: 1
    })

    await run(timing)

    expect(core.warning.mock.calls).toEqual([
      ['CodeClarity found 1 high vulnerability']
    ])
    expect(core.setOutput.mock.calls.map(([name]) => name)).toEqual([
      'vulnerabilities',
      'maliciousPackages'
    ])
    expect(core.setFailed).toHaveBeenCalledTimes(1)
    expect(core.setFailed.mock.invocationCallOrder[0]).toBeGreaterThan(
      Math.max(...core.setOutput.mock.invocationCallOrder)
    )
  })

  it('reports skipped folders when the results cannot be read', async () => {
    stubRun(none, [], undefined, {
      [`GET ${org}/projects/p/analyses/an`]: {
        body: {
          data: {
            status: 'completed',
            steps: [
              [{ Result: { skipped_folders: [{ path: 'a', reason: 'b' }] } }]
            ]
          }
        }
      },
      [`${results}/vulnerabilities/stats`]: { status: 404, body: {} }
    })

    await run(timing)

    expect(core.info).toHaveBeenCalledWith('Skipped folder: a: b')
    expect(core.setFailed).toHaveBeenCalledTimes(2)
  })

  it('lists at most 20 skipped folders, each once', async () => {
    const folders = Array.from({ length: 50 }, (_, i) => ({
      path: `examples/${i}`,
      reason: noLockfile
    }))
    // Two plugins can report the same folder.
    stubSkipped([...folders, ...folders])

    await run(timing)

    const listed = core.info.mock.calls
      .map(([line]) => line)
      .filter((line) => line.startsWith('Skipped folder: '))
    expect(listed).toHaveLength(20)
    expect(core.info).toHaveBeenCalledWith('and 30 more skipped folders')
    expect(core.setFailed).toHaveBeenCalledWith(
      expect.stringContaining('50 folders were skipped')
    )
  })

  it('keeps workflow commands in a skipped folder out of the log', async () => {
    stubSkipped([
      { path: 'a\r\n::error::x', reason: '\u001b[2K\u2028##[error]y\u202e' },
      { path: '::add-mask::z', reason: 'r'.repeat(500) },
      { path: 7 }
    ])

    await run(timing)

    const listed = core.info.mock.calls
      .map(([line]) => line)
      .filter((line) => line.startsWith('Skipped folder: '))
    expect(listed).toEqual([
      'Skipped folder: a??::error::x: ??2K????error?y?',
      `Skipped folder: ::add-mask::z: ${'r'.repeat(200)}...`,
      'Skipped folder: unnamed folder: no reason given'
    ])
  })

  it.each([
    ['no steps', undefined],
    ['steps without the field', [[{ Name: 'js-sbom', Result: {} }]]],
    ['an empty list', [[{ Result: { skipped_folders: [] } }]]],
    ['a null list', [[{ Result: { skipped_folders: null } }]]],
    ['steps of another shape', [null, [null, { Result: 'text' }], 'x']]
  ])('passes without a warning on %s', async (_, steps) => {
    stubSteps(steps)

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning).not.toHaveBeenCalled()
  })

  it('leaves allowSkippedFolders off by default in action.yml', () => {
    expect(readFileSync('action.yml', 'utf8')).toMatch(
      /^ {2}allowSkippedFolders:\n(?: {4}.*\n)* {4}default: 'false'$/m
    )
  })

  describe('with an analyzer that includes CodeQL', () => {
    const withCodeQL = {
      [`GET ${org}/analyzers`]: {
        body: {
          data: [
            {
              id: 'a',
              name: 'Default Analyzer',
              steps: [[{ name: 'codeql', config: { language: {} } }]]
            }
          ],
          total_pages: 1
        }
      }
    }

    it('refuses to start without codeqlLanguage', async () => {
      const calls = stubRun(none, ['completed'], undefined, withCodeQL)

      await run(timing)

      expect(core.setFailed).toHaveBeenCalledWith(
        expect.stringContaining(
          'the analyzer "Default Analyzer" runs CodeQL: set the codeqlLanguage input'
        )
      )
      // Only the analyzers were read: no project was looked up or created, nothing started.
      expect(calls.length).toBeGreaterThan(0)
      expect(calls.every((call) => call.path.includes('/analyzers'))).toBe(true)
    })

    it('sends codeqlLanguage to CodeQL', async () => {
      const calls = stubRun(none, ['completed'], undefined, withCodeQL)
      inputs.codeqlLanguage = 'javascript-typescript'

      await run(timing)

      const start = calls.find((call) => call.method === 'POST')
      expect(start?.body).toMatchObject({
        config: { codeql: { language: 'javascript-typescript' } }
      })
    })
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
    ['failOnMalicious', 'no', 'Not a boolean: failOnMalicious'],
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

  /** The Markdown of the job summary, which a run writes once. */
  const writtenSummary = () => {
    expect(core.summary.write).toHaveBeenCalledTimes(1)
    return core.summary.addRaw.mock.calls.map(([text]) => text).join('')
  }

  it('writes the counts to the job summary, also when they fail the job', async () => {
    stubRun({ ...none, critical: 2, none: 1 })
    inputs.failOnCritical = 'true'

    await run(timing)

    expect(core.setFailed).toHaveBeenCalledTimes(1)
    expect(writtenSummary()).toContain(`## CodeClarity

Analysis \`an\` of \`acme/api\`, branch \`main\`.

### Vulnerabilities

| Workspace | Critical | High | Medium | Low | Info |
| --- | ---: | ---: | ---: | ---: | ---: |
| \`.\` | 2 | 0 | 0 | 0 | 1 |
`)
  })

  it('totals the workspaces in the job summary and says that some are missing', async () => {
    const answer = { body: { data: [] } }
    const strange = 'a|b`<c>'
    const statsRoute = (workspace: string) =>
      `${results}/vulnerabilities/stats?${new URLSearchParams({ workspace })}`
    stubWorkspaces(
      { '.': answer, [strange]: answer, unread: answer },
      {
        [statsRoute('.')]: { body: { data: counts({ ...none, high: 3 }) } },
        [statsRoute(strange)]: { body: { data: counts({ ...none, high: 1 }) } },
        [statsRoute('unread')]: { status: 500, body: {} }
      }
    )

    await run(timing)

    const summary = writtenSummary()
    expect(summary).toContain('| **Total** | 0 | 4 | 0 | 0 | 0 |')
    expect(summary).toContain('| `a?b??c?` | 0 | 1 | 0 | 0 | 0 |')
    expect(summary).toContain('**Incomplete:** 1 workspace could not be read.')
  })

  it('says in the job summary that the results could not be read', async () => {
    stubRun(none, ['completed'], undefined, {
      [`${results}/sbom/workspaces`]: { status: 403, body: {} }
    })

    await run(timing)

    expect(writtenSummary()).toContain('They could not be read.')
  })

  it('writes no job summary when the analysis fails', async () => {
    stubRun(none, ['failed'])

    await run(timing)

    expect(core.summary.write).not.toHaveBeenCalled()
  })

  it('only warns when the job summary cannot be written', async () => {
    stubRun()
    core.summary.write.mockRejectedValueOnce(new Error('no summary file'))

    await run(timing)

    expect(core.setFailed).not.toHaveBeenCalled()
    expect(core.warning.mock.calls).toEqual([
      ['Could not write the job summary: no summary file']
    ])
  })

  it('names malicious packages and skipped folders in the job summary', async () => {
    stubRun(
      none,
      [],
      {
        body: {
          data: [
            advisory('evil'),
            advisory('evil', '1.2.3', 'MAL-2026-2'),
            advisory('w`o\nrse')
          ]
        }
      },
      {
        [`GET ${org}/projects/p/analyses/an`]: {
          body: {
            data: {
              status: 'completed',
              steps: [
                [
                  {
                    Result: {
                      skipped_folders: [{ path: 'web', reason: noLockfile }]
                    }
                  }
                ]
              ]
            }
          }
        }
      }
    )

    await run(timing)

    expect(writtenSummary()).toContain(`### Known malicious packages

- \`evil@1.2.3\`: \`MAL-2026-1\`, \`MAL-2026-2\`
- \`w?o?rse@1.2.3\`: \`MAL-2026-1\`

### Skipped folders

The analysis is incomplete: these folders were not analyzed.

- \`web\`: \`${noLockfile}\`
`)
  })

  it('leaves skipped folders out of the job summary when there are none', async () => {
    stubRun()

    await run(timing)

    const summary = writtenSummary()
    expect(summary).toContain('### Known malicious packages\n\nNone.\n')
    expect(summary).not.toContain('Skipped folders')
  })

  it('cuts a long list in the job summary', async () => {
    stubMalicious(
      ...Array.from({ length: 53 }, (_, index) => advisory(`evil-${index}`))
    )

    await run(timing)

    const summary = writtenSummary()
    expect(summary.match(/^- /gm)).toHaveLength(50)
    expect(summary).toContain('\n\nAnd 3 more packages.\n')
  })
})
