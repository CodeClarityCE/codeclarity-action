/** The part of a CodeClarity instance one Organization token can reach. */
export interface Connection {
  /** The API's base URL, such as https://codeclarity.example.com/api. */
  url: string
  organizationId: string
  token: string
}

interface Plugin {
  name: string
  config?: Record<string, unknown> | null
}

export interface Analyzer {
  id: string
  name: string
  steps: Plugin[][]
}

interface Project {
  id: string
  url: string
}

interface Page<T> {
  data: T[]
  total_pages: number
}

export interface VulnerabilityStats {
  number_of_critical: number
  number_of_high: number
  number_of_medium: number
  number_of_low: number
  number_of_none: number
}

/** The vulnerability counts of every workspace, added up, and of each one. */
export interface VulnerabilityResult {
  /**
   * The API's stats of a single workspace, or the sum of its counts over
   * several: a vulnerability found in two workspaces counts twice.
   */
  data: VulnerabilityStats & Record<string, unknown>
  /** Each workspace's severity counts. */
  workspaces: Record<string, VulnerabilityStats>
}

const SEVERITY_COUNTS = [
  'number_of_critical',
  'number_of_high',
  'number_of_medium',
  'number_of_low',
  'number_of_none'
] as const

/** A package version known to be malicious, under the API's field names. */
export interface MaliciousPackage {
  AdvisoryId: string
  AffectedDependency: string
  AffectedVersion: string
  DirectDependency: boolean
}

/** The longest branch name the API stores. */
const MAX_BRANCH_LENGTH = 25

/** An error answer of the API. */
class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number
  ) {
    super(message)
  }
}

/** An analysis that ended without results. */
class AnalysisFailed extends Error {}

const ENDED_WELL = ['completed', 'finished', 'success']
const ENDED_BADLY = ['failed', 'failure', 'cancelled']

/**
 * Makes outside text safe to log: the runner acts on lines that start with ::
 * and on ##[ anywhere in a line.
 *
 * @param text The text, such as a package name.
 * @returns The text with every unexpected character replaced by a question mark.
 */
export function printable(text: string): string {
  return String(text).replace(/[^\w.,@/~+:!*'() -]/g, '?')
}

/** How many characters of a folder's name or reason are shown. */
const MAX_SHOWN_LENGTH = 200

/**
 * Makes a skipped folder's name or reason safe to log, and cuts a long one.
 *
 * @param text The name or the reason.
 * @returns The printable text.
 */
export function shortened(text: string): string {
  return text.length > MAX_SHOWN_LENGTH
    ? `${printable(text.slice(0, MAX_SHOWN_LENGTH))}...`
    : printable(text)
}

/**
 * Calls a route of the organization and returns its JSON answer.
 *
 * @param connection The instance, organization and token.
 * @param action What the call does, for the error message.
 * @param path The route under /org/<id>.
 * @param body The JSON body; a call with one is a POST.
 * @param signal Ends the call early.
 * @returns The decoded answer.
 */
async function call<T>(
  connection: Connection,
  action: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal
): Promise<T> {
  const org = encodeURIComponent(connection.organizationId)
  const url = `${connection.url.replace(/\/+$/, '')}/org/${org}${path}`
  let response: Response
  try {
    response = await fetch(url, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${connection.token}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      ...(signal ? { signal } : {})
    })
  } catch (error) {
    // fetch only says "fetch failed"; its cause names the refused connection
    // or the certificate.
    const { message, cause } = error as Error
    const reason = cause instanceof Error ? cause.message || message : message
    throw new Error(
      `Could not ${action}: cannot reach ${connection.url}: ${reason}`,
      { cause: error }
    )
  }
  if (response.ok) {
    try {
      return (await response.json()) as T
    } catch (error) {
      throw new Error(
        `Could not ${action}: ${connection.url} did not answer with JSON. Check that CODECLARITY_URL is the API's address, such as https://codeclarity.example.com/api`,
        { cause: error }
      )
    }
  }

  const answer = (await response.json().catch(() => ({}))) as {
    error_message?: string
  }
  let reason = `HTTP ${response.status}`
  if (answer.error_message) reason = `${answer.error_message} (${reason})`
  if (response.status === 401) {
    reason += '. Check that the Organization token has not expired'
  } else if (response.status === 403) {
    reason +=
      '. The Organization token needs the analyze scope in this organization'
  }
  throw new ApiError(`Could not ${action}: ${reason}`, response.status)
}

/**
 * Reads every page of a paginated route.
 *
 * @param connection The instance, organization and token.
 * @param action What the call does, for the error message.
 * @param path The route under /org/<id>.
 * @param query Extra query parameters.
 * @returns The items of all pages.
 */
async function all<T>(
  connection: Connection,
  action: string,
  path: string,
  query: Record<string, string> = {}
): Promise<T[]> {
  const items: T[] = []
  for (let page = 0; ; page++) {
    const params = new URLSearchParams({
      ...query,
      page: `${page}`,
      entries_per_page: '100'
    })
    const answer = await call<Page<T>>(connection, action, `${path}?${params}`)
    items.push(...answer.data)
    if (page + 1 >= answer.total_pages) return items
  }
}

/**
 * Finds the project imported from a repository.
 *
 * @param connection The instance, organization and token.
 * @param serverUrl The git server, with or without https://.
 * @param projectName The repository's owner/name.
 * @returns The project's id.
 */
export async function getProject(
  connection: Connection,
  serverUrl: string,
  projectName: string
): Promise<string> {
  const server = /^https?:\/\//.test(serverUrl)
    ? serverUrl
    : `https://${serverUrl}`
  const url = `${server.replace(/\/+$/, '')}/${projectName}`
  // Compared here: the API's search is case sensitive and matches part of a name.
  const projects = await all<Project>(connection, 'list projects', '/projects')
  // Each member who imports a repository gets a project of their own. The list
  // is newest first; take the oldest, so a later import does not change which
  // project's exceptions apply.
  const project = projects
    .filter((p) => p.url.toLowerCase() === url.toLowerCase())
    .at(-1)
  if (!project) {
    throw new Error(
      `No project for ${url} in this organization. Import the repository once in the CodeClarity web app: an Organization token cannot import it`
    )
  }
  return project.id
}

/**
 * Throws for a branch the API cannot analyze, which it answers with a bare 500.
 *
 * @param branch The branch to analyze.
 */
export function assertBranchFits(branch: string): void {
  const length = [...branch].length
  if (length > MAX_BRANCH_LENGTH) {
    throw new Error(
      `CodeClarity cannot analyze branch ${branch}: its name has ${length} characters, and the API stores at most ${MAX_BRANCH_LENGTH}`
    )
  }
}

/**
 * Finds an analyzer by name or id.
 *
 * @param connection The instance, organization and token.
 * @param wanted The analyzer's name or id.
 * @returns The analyzer.
 */
export async function getAnalyzer(
  connection: Connection,
  wanted: string
): Promise<Analyzer> {
  const analyzers = await all<Analyzer>(
    connection,
    'list analyzers',
    '/analyzers'
  )
  const analyzer = analyzers.find((a) => a.id === wanted || a.name === wanted)
  if (!analyzer) {
    const names = analyzers.map((a) => `"${a.name}"`).join(', ')
    throw new Error(`No analyzer "${wanted}"; the organization has ${names}`)
  }
  return analyzer
}

/**
 * Refuses an analyzer that includes CodeQL when no language is given: its step would fail.
 *
 * @param analyzer The analyzer to run.
 * @param codeqlLanguage The codeqlLanguage input.
 */
export function assertCodeQLLanguage(
  analyzer: Analyzer,
  codeqlLanguage: string
): void {
  const runsCodeQL = analyzer.steps
    .flat()
    .some((plugin) => plugin.name === 'codeql')
  if (runsCodeQL && !codeqlLanguage) {
    throw new Error(
      `the analyzer "${analyzer.name}" runs CodeQL: set the codeqlLanguage input, such as javascript-typescript`
    )
  }
}

/**
 * Configures each plugin that takes options, as the codeclarity CLI does.
 *
 * @param analyzer The analyzer to run.
 * @param source Where the instance keeps the project's source.
 * @param branch The branch to analyze.
 * @param codeqlLanguage The language CodeQL analyzes.
 * @returns The options by plugin name.
 */
function pluginConfig(
  analyzer: Analyzer,
  source: string,
  branch: string,
  codeqlLanguage: string
): Record<string, Record<string, unknown>> {
  const config: Record<string, Record<string, unknown>> = {}
  for (const plugin of analyzer.steps.flat()) {
    if (Object.keys(plugin.config ?? {}).length === 0) continue
    if (plugin.name.endsWith('-sbom')) {
      config[plugin.name] = { branch, project: source }
    } else if (plugin.name === 'license-finder') {
      config[plugin.name] = { licensePolicy: [] }
    } else if (plugin.name === 'codeql') {
      config[plugin.name] = { project: source, language: codeqlLanguage }
    } else if (plugin.name !== 'vuln-finder') {
      // vuln-finder's only option, vulnerability policies, is retired.
      config[plugin.name] = {}
    }
  }
  return config
}

/**
 * Starts an analysis of a project's branch.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analyzer The analyzer to run.
 * @param branch The branch to analyze.
 * @param codeqlLanguage The language CodeQL analyzes, for an analyzer that includes it.
 * @returns The analysis's id.
 */
export async function startAnalysis(
  connection: Connection,
  projectId: string,
  analyzer: Analyzer,
  branch: string,
  codeqlLanguage = ''
): Promise<string> {
  const source = `${connection.organizationId}/projects/${projectId}/${branch}`
  const answer = await call<{ id?: string }>(
    connection,
    'start the analysis',
    `/projects/${projectId}/analyses`,
    {
      analyzer_id: analyzer.id,
      branch,
      config: pluginConfig(analyzer, source, branch, codeqlLanguage)
    }
  )
  if (!answer.id) {
    throw new Error('Could not start the analysis: no analysis ID returned')
  }
  return answer.id
}

/** How long waitForAnalysis waits, in milliseconds. */
export interface Timing {
  /** The longest wait for the analysis to end. */
  timeout: number
  /** The wait before the second check; it doubles up to maxInterval. */
  interval: number
  maxInterval: number
  /** The longest wait for exceptions to apply after the analysis succeeded. */
  exceptionsTimeout: number
  /** The wait between two checks of whether exceptions apply. */
  exceptionsInterval: number
  /** The fixed wait instead, for an API that does not say if exceptions apply. */
  settle: number
}

const DEFAULT_TIMING: Timing = {
  timeout: 30 * 60_000,
  interval: 5_000,
  maxInterval: 30_000,
  // The API applies exceptions from a sweep that runs every 10 seconds.
  exceptionsTimeout: 60_000,
  exceptionsInterval: 5_000,
  settle: 15_000
}

/** Checks in a row that may fail before the wait is given up. */
const MAX_FAILED_CHECKS = 5

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms))

/** An analysis, as far as the waits read it. */
interface Analysis {
  status: string
  failure_reason?: string | null
  /** Missing when the API is older than this field. */
  exceptions_applied?: boolean
  /** The plugins' results by stage; their shape is not checked here. */
  steps?: unknown
}

/** A project folder an analysis found but did not analyze, and why. */
export interface SkippedFolder {
  path: string
  reason: string
}

/** A succeeded analysis. */
export interface EndedAnalysis {
  /** Why exceptions may not apply yet, or undefined once they do. */
  notApplied?: string
  /** The folders its steps skipped, each once. */
  skippedFolders: SkippedFolder[]
}

/**
 * Lists the folders an analysis's steps skipped. The list is empty when the API
 * or the analysis is older than it.
 *
 * @param steps The analysis's steps, as the API sent them.
 * @returns The folders, each once.
 */
function readSkippedFolders(steps: unknown): SkippedFolder[] {
  const list = (value: unknown): unknown[] =>
    Array.isArray(value) ? value : []
  const found = new Map<string, SkippedFolder>()
  for (const step of list(steps).flatMap(list)) {
    const { Result } = (step ?? {}) as {
      Result?: { skipped_folders?: unknown } | null
    }
    for (const folder of list(Result?.skipped_folders)) {
      const { path, reason } = (folder ?? {}) as Record<string, unknown>
      const entry = {
        path: typeof path === 'string' && path ? path : 'unnamed folder',
        reason:
          typeof reason === 'string' && reason ? reason : 'no reason given'
      }
      found.set(JSON.stringify(entry), entry)
    }
  }
  return [...found.values()]
}

/**
 * Reads an analysis.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param signal Ends the call early.
 * @returns The analysis.
 */
async function readAnalysis(
  connection: Connection,
  projectId: string,
  analysisId: string,
  signal?: AbortSignal
): Promise<Analysis> {
  const { data } = await call<{ data: Analysis }>(
    connection,
    'read the analysis',
    `/projects/${projectId}/analyses/${analysisId}`,
    undefined,
    signal
  )
  return data
}

/**
 * Tells whether the API refused a call in a way that trying again does not fix.
 *
 * @param error What the call threw.
 * @returns True for a client error other than a timeout or a rate limit.
 */
function refused(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status < 500 &&
    ![408, 429].includes(error.status)
  )
}

/**
 * Waits until exceptions apply to a succeeded analysis. A failed check is tried
 * again until the time is up, unless the API refused it.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param timing How long to wait.
 * @returns Why exceptions may not apply yet, or undefined once they do.
 */
async function waitForExceptions(
  connection: Connection,
  projectId: string,
  analysisId: string,
  timing: Timing
): Promise<string | undefined> {
  const signal = AbortSignal.timeout(timing.exceptionsTimeout)
  // The error of the last check, undefined when it was answered.
  let failure: unknown
  while (!signal.aborted && !refused(failure)) {
    await sleep(timing.exceptionsInterval)
    try {
      const analysis = await readAnalysis(
        connection,
        projectId,
        analysisId,
        signal
      )
      if (analysis.exceptions_applied) return undefined
      failure = undefined
    } catch (error) {
      // A check cut off by the limit says less than the failure before it.
      if (!failure || !signal.aborted) failure = error
    }
  }
  if (failure) {
    const reason = failure instanceof Error ? failure.message : String(failure)
    return `Could not read whether exceptions apply to analysis ${analysisId}: ${reason}`
  }
  return `Exceptions do not apply to analysis ${analysisId} yet`
}

/**
 * Waits until an analysis ends and its exceptions apply. Throws if the analysis
 * fails or takes too long. An unreachable API or a server error is tried again.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param timing How long to wait.
 * @returns What the ended analysis says besides its results.
 */
export async function waitForAnalysis(
  connection: Connection,
  projectId: string,
  analysisId: string,
  timing: Timing = DEFAULT_TIMING
): Promise<EndedAnalysis> {
  const deadline = Date.now() + timing.timeout
  let interval = timing.interval
  let status = 'requested'
  let failedChecks = 0
  let applied: boolean | undefined
  let skippedFolders: SkippedFolder[]
  for (;;) {
    try {
      const data = await readAnalysis(connection, projectId, analysisId)
      failedChecks = 0
      status = data.status
      if (ENDED_WELL.includes(status)) {
        applied = data.exceptions_applied
        skippedFolders = readSkippedFolders(data.steps)
        break
      }
      if (ENDED_BADLY.includes(status)) {
        const reason = data.failure_reason ? `: ${data.failure_reason}` : ''
        throw new AnalysisFailed(
          `Analysis ${analysisId} ended as ${status}${reason}`
        )
      }
    } catch (error) {
      if (error instanceof AnalysisFailed) throw error
      if (error instanceof ApiError && error.status < 500) throw error
      failedChecks++
      if (failedChecks >= MAX_FAILED_CHECKS) throw error
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `Analysis ${analysisId} is still ${status} after ${timing.timeout / 60_000} minutes`
      )
    }
    await sleep(interval)
    interval = Math.min(2 * interval, timing.maxInterval)
  }
  if (typeof applied !== 'boolean') {
    await sleep(timing.settle)
    return { skippedFolders }
  }
  if (applied) return { skippedFolders }
  const notApplied = await waitForExceptions(
    connection,
    projectId,
    analysisId,
    timing
  )
  return { notApplied, skippedFolders }
}

/**
 * Adds up the API's stats of several workspaces. Means and maximums are left
 * out, because they cannot be added up.
 *
 * @param stats The stats of each workspace.
 * @returns The sum of every count.
 */
function addUp(
  stats: VulnerabilityResult['data'][]
): VulnerabilityResult['data'] {
  const total: Record<string, number> = Object.fromEntries(
    SEVERITY_COUNTS.map((count) => [count, 0])
  )
  for (const [key, value] of stats.flatMap((one) => Object.entries(one))) {
    if (/^(graded_)?number_of_/.test(key) && typeof value === 'number') {
      total[key] = (total[key] ?? 0) + value
    }
  }
  return total as unknown as VulnerabilityResult['data']
}

/**
 * Reads how many vulnerabilities an ended analysis found in every workspace.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param workspaces The analysis's workspaces, from getWorkspaces.
 * @returns The counts of the workspaces that could be read, and one error per
 *   workspace that could not.
 */
export async function getResult(
  connection: Connection,
  projectId: string,
  analysisId: string,
  workspaces: string[]
): Promise<{ result: VulnerabilityResult; errors: unknown[] }> {
  const errors: unknown[] = []
  const stats: VulnerabilityResult['data'][] = []
  const byWorkspace: Record<string, VulnerabilityStats> = {}
  for (const workspace of workspaces) {
    const action =
      workspaces.length === 1
        ? 'read the results'
        : `read the results of workspace ${printable(workspace)}`
    try {
      const { data } = await call<{ data?: VulnerabilityResult['data'] }>(
        connection,
        action,
        `/projects/${projectId}/analysis/${analysisId}/vulnerabilities/stats?${new URLSearchParams({ workspace })}`
      )
      if (
        !data ||
        SEVERITY_COUNTS.some((count) => typeof data[count] !== 'number')
      ) {
        throw new Error(`Could not ${action}: unexpected answer`)
      }
      stats.push(data)
      byWorkspace[workspace] = Object.fromEntries(
        SEVERITY_COUNTS.map((count) => [count, data[count]])
      ) as unknown as VulnerabilityStats
    } catch (error) {
      errors.push(error)
    }
  }
  const data =
    workspaces.length === 1 && stats.length === 1 ? stats[0] : addUp(stats)
  return { result: { data, workspaces: byWorkspace }, errors }
}

/**
 * Reads the workspaces of an ended analysis. A nested project with its own lock
 * file has a workspace of its own. An unreachable API or a server error is tried
 * again, because no result can be read without them.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param timing How long to wait between two tries.
 * @returns The workspaces' names.
 */
export async function getWorkspaces(
  connection: Connection,
  projectId: string,
  analysisId: string,
  timing: Timing = DEFAULT_TIMING
): Promise<string[]> {
  const action = 'read the workspaces'
  const read = () =>
    call<{ data?: { workspaces?: string[] } }>(
      connection,
      action,
      `/projects/${projectId}/analysis/${analysisId}/sbom/workspaces`
    )
  let answer: Awaited<ReturnType<typeof read>> | undefined
  let interval = timing.interval
  for (let failed = 0; !answer; ) {
    try {
      answer = await read()
    } catch (error) {
      failed++
      if (refused(error) || failed >= MAX_FAILED_CHECKS) throw error
      await sleep(interval)
      interval = Math.min(interval * 2, timing.maxInterval)
    }
  }
  const { data } = answer
  // Without a workspace nothing would be checked, which must not pass.
  if (!Array.isArray(data?.workspaces) || data.workspaces.length === 0) {
    throw new Error(`Could not ${action}: unexpected answer`)
  }
  return data.workspaces
}

/**
 * Reads the known malicious packages an ended analysis found in any workspace.
 * The API counts them apart from the vulnerabilities.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param workspaces The analysis's workspaces, from getWorkspaces.
 * @returns One entry per advisory and package version, without the advisory's
 *   long description, direct if it is direct in any workspace; and one error per
 *   workspace that could not be read.
 */
export async function getMaliciousPackages(
  connection: Connection,
  projectId: string,
  analysisId: string,
  workspaces: string[]
): Promise<{ advisories: MaliciousPackage[]; errors: unknown[] }> {
  const errors: unknown[] = []
  const found = new Map<string, MaliciousPackage>()
  for (const workspace of workspaces) {
    const action = `read the malicious packages of workspace ${printable(workspace)}`
    try {
      const { data } = await call<{ data?: MaliciousPackage[] }>(
        connection,
        action,
        `/projects/${projectId}/analysis/${analysisId}/vulnerabilities/malicious-packages?${new URLSearchParams({ workspace })}`
      )
      if (!Array.isArray(data)) {
        throw new Error(`Could not ${action}: unexpected answer`)
      }
      for (const advisory of data) {
        const { AdvisoryId, AffectedDependency, AffectedVersion } = advisory
        const key = JSON.stringify([
          AdvisoryId,
          AffectedDependency,
          AffectedVersion
        ])
        found.set(key, {
          AdvisoryId,
          AffectedDependency,
          AffectedVersion,
          DirectDependency:
            advisory.DirectDependency ||
            found.get(key)?.DirectDependency === true
        })
      }
    } catch (error) {
      errors.push(error)
    }
  }
  return { advisories: [...found.values()], errors }
}
