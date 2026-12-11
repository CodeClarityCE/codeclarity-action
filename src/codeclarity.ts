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

export interface VulnerabilityResponse {
  data: VulnerabilityStats
  status_code: number
}

const ENDED_WELL = ['completed', 'finished', 'success']
const ENDED_BADLY = ['failed', 'failure', 'cancelled']

/**
 * Calls a route of the organization and returns its JSON answer.
 *
 * @param connection The instance, organization and token.
 * @param action What the call does, for the error message.
 * @param path The route under /org/<id>.
 * @param body The JSON body; a call with one is a POST.
 * @returns The decoded answer.
 */
async function call<T>(
  connection: Connection,
  action: string,
  path: string,
  body?: unknown
): Promise<T> {
  const org = encodeURIComponent(connection.organizationId)
  const response = await fetch(
    `${connection.url.replace(/\/+$/, '')}/org/${org}${path}`,
    {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${connection.token}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) })
    }
  )
  if (response.ok) return (await response.json()) as T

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
  throw new Error(`Could not ${action}: ${reason}`)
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
  const project = projects.find(
    (p) => p.url.toLowerCase() === url.toLowerCase()
  )
  if (!project) {
    throw new Error(
      `No project for ${url} in this organization. Import the repository once in the CodeClarity web app: an Organization token cannot import it`
    )
  }
  return project.id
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
 * Configures each plugin that takes options, as the codeclarity CLI does.
 *
 * @param analyzer The analyzer to run.
 * @param source Where the instance keeps the project's source.
 * @param branch The branch to analyze.
 * @returns The options by plugin name.
 */
function pluginConfig(
  analyzer: Analyzer,
  source: string,
  branch: string
): Record<string, Record<string, unknown>> {
  const config: Record<string, Record<string, unknown>> = {}
  for (const plugin of analyzer.steps.flat()) {
    if (Object.keys(plugin.config ?? {}).length === 0) continue
    if (plugin.name.endsWith('-sbom')) {
      config[plugin.name] = { branch, project: source }
    } else if (plugin.name === 'license-finder') {
      config[plugin.name] = { licensePolicy: [] }
    } else if (plugin.name === 'codeql') {
      config[plugin.name] = { project: source }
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
 * @returns The analysis's id.
 */
export async function startAnalysis(
  connection: Connection,
  projectId: string,
  analyzer: Analyzer,
  branch: string
): Promise<string> {
  const source = `${connection.organizationId}/projects/${projectId}/${branch}`
  const answer = await call<{ id?: string }>(
    connection,
    'start the analysis',
    `/projects/${projectId}/analyses`,
    {
      analyzer_id: analyzer.id,
      branch,
      config: pluginConfig(analyzer, source, branch)
    }
  )
  if (!answer.id) {
    throw new Error('Could not start the analysis: no analysis ID returned')
  }
  return answer.id
}

/**
 * Waits until an analysis ends, and throws if it fails or takes too long.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param timing How long to wait in all, and between two checks.
 */
export async function waitForAnalysis(
  connection: Connection,
  projectId: string,
  analysisId: string,
  timing = { timeoutMs: 30 * 60_000, intervalMs: 5_000 }
): Promise<void> {
  const deadline = Date.now() + timing.timeoutMs
  for (;;) {
    const { data } = await call<{ data: { status: string } }>(
      connection,
      'read the analysis',
      `/projects/${projectId}/analyses/${analysisId}`
    )
    if (ENDED_WELL.includes(data.status)) return
    if (ENDED_BADLY.includes(data.status)) {
      throw new Error(`Analysis ${analysisId} ${data.status}`)
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `Analysis ${analysisId} is still ${data.status} after ${timing.timeoutMs / 60_000} minutes`
      )
    }
    await new Promise((resolve) => setTimeout(resolve, timing.intervalMs))
  }
}

/**
 * Reads how many vulnerabilities of each severity an ended analysis found.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @returns The API's answer.
 */
export async function getResult(
  connection: Connection,
  projectId: string,
  analysisId: string
): Promise<VulnerabilityResponse> {
  const result = await call<VulnerabilityResponse>(
    connection,
    'read the results',
    `/projects/${projectId}/analysis/${analysisId}/vulnerabilities/stats?workspace=.`
  )
  if (typeof result.data?.number_of_critical !== 'number') {
    throw new Error('Could not read the results: unexpected answer')
  }
  return result
}
