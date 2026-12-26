import * as core from '@actions/core'
import {
  assertBranchFits,
  assertCodeQLLanguage,
  getAnalyzer,
  getMaliciousPackages,
  getProject,
  getResult,
  getWorkspaces,
  printable,
  shortened,
  startAnalysis,
  waitForAnalysis,
  type Connection,
  type SkippedFolder,
  type Timing
} from './codeclarity.js'
import { summaryMarkdown, type Findings } from './summary.js'

/**
 * Reads the instance, organization and token from the environment, under the
 * names the codeclarity CLI uses.
 *
 * @returns The connection.
 */
function readConnection(): Connection {
  const names = ['CODECLARITY_URL', 'CODECLARITY_ORG', 'CODECLARITY_TOKEN']
  const missing = names.filter((name) => !process.env[name])
  if (missing.length > 0) {
    let message = `Missing environment variables: ${missing.join(', ')}`
    if (process.env.EMAIL || process.env.PASSWORD) {
      message +=
        '. EMAIL, PASSWORD and DOMAIN are no longer used: sign in with an Organization token'
    }
    throw new Error(message)
  }
  const [url, organizationId, token] = names.map((name) => process.env[name]!)
  core.setSecret(token)
  return { url, organizationId, token }
}

/** Which findings fail the run. */
type FailOn = Record<
  'critical' | 'high' | 'medium' | 'low' | 'info' | 'malicious',
  boolean
>

/** How many skipped folders the log lists. */
const MAX_SKIPPED_SHOWN = 20

/**
 * Fails the run with an error's message.
 *
 * @param error What was thrown.
 */
function fail(error: unknown): void {
  core.setFailed(error instanceof Error ? error.message : String(error))
}

/**
 * Reports the vulnerabilities of an ended analysis and sets their output.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param workspaces The analysis's workspaces.
 * @param failOn Which findings fail the run; the others only warn.
 * @returns What it read, for the job summary.
 */
async function reportVulnerabilities(
  connection: Connection,
  projectId: string,
  analysisId: string,
  workspaces: string[],
  failOn: FailOn
): Promise<Partial<Findings>> {
  const { result, errors } = await getResult(
    connection,
    projectId,
    analysisId,
    workspaces
  )
  if (workspaces.length > 1) {
    for (const [workspace, counts] of Object.entries(result.workspaces)) {
      core.info(
        `Workspace ${printable(workspace)}: ${counts.number_of_critical} critical, ${counts.number_of_high} high, ${counts.number_of_medium} medium, ${counts.number_of_low} low, ${counts.number_of_none} info`
      )
    }
  }

  const severityLevels = [
    {
      key: 'critical',
      count: result.data.number_of_critical,
      fail: failOn.critical
    },
    { key: 'high', count: result.data.number_of_high, fail: failOn.high },
    {
      key: 'medium',
      count: result.data.number_of_medium,
      fail: failOn.medium
    },
    { key: 'low', count: result.data.number_of_low, fail: failOn.low },
    // Vulnerabilities of severity none, and those without a score.
    { key: 'info', count: result.data.number_of_none, fail: failOn.info }
  ]

  for (const level of severityLevels) {
    if (level.count > 0) {
      const noun = level.count === 1 ? 'vulnerability' : 'vulnerabilities'
      const message = `CodeClarity found ${level.count} ${level.key} ${noun}`
      if (level.fail) {
        core.setFailed(message)
      } else {
        core.warning(message)
      }
    }
  }

  // Counts of zero mean none, so they need every workspace.
  if (errors.length === 0 || severityLevels.some((level) => level.count > 0)) {
    core.setOutput('vulnerabilities', result)
  }
  if (errors.length > 0 && errors.length < workspaces.length) {
    const noun = errors.length === 1 ? 'workspace' : 'workspaces'
    core.warning(
      `The vulnerability counts are incomplete: ${errors.length} ${noun} could not be read`
    )
  }
  errors.forEach(fail)
  return { vulnerabilities: { result, unread: errors.length } }
}

/**
 * Names the known malicious packages of an ended analysis and sets their output.
 *
 * @param connection The instance, organization and token.
 * @param projectId The project's id.
 * @param analysisId The analysis's id.
 * @param workspaces The analysis's workspaces.
 * @param failOn Which findings fail the run; the others only warn.
 * @returns What it read, for the job summary.
 */
async function reportMaliciousPackages(
  connection: Connection,
  projectId: string,
  analysisId: string,
  workspaces: string[],
  failOn: FailOn
): Promise<Partial<Findings>> {
  const { advisories, errors } = await getMaliciousPackages(
    connection,
    projectId,
    analysisId,
    workspaces
  )
  // An empty output means none, so it needs every workspace.
  if (advisories.length > 0 || errors.length === 0) {
    core.setOutput('maliciousPackages', advisories)
  }
  // A package version can have several advisories; it counts once.
  const packages = new Set<string>()
  for (const advisory of advisories) {
    const name = `${advisory.AffectedDependency}@${advisory.AffectedVersion}`
    packages.add(name)
    core.info(
      `Known malicious package: ${printable(name)} (${printable(advisory.AdvisoryId)})`
    )
  }
  if (packages.size > 0) {
    const noun = packages.size === 1 ? 'package' : 'packages'
    const message = `CodeClarity found ${packages.size} known malicious ${noun}`
    if (failOn.malicious) {
      core.setFailed(message)
    } else {
      core.warning(message)
    }
  }
  if (errors.length > 0) {
    const noun = errors.length === 1 ? 'workspace' : 'workspaces'
    core.warning(
      `The list of malicious packages is incomplete: ${errors.length} ${noun} could not be read`
    )
    errors.forEach(fail)
  }
  return { malicious: { advisories, unread: errors.length } }
}

/**
 * Lists the folders an analysis skipped, so its results are not taken as complete.
 *
 * @param folders The skipped folders.
 * @param failOn Which findings fail the run; if any do, a skipped folder does too.
 * @param allowed Only warn, whatever failOn says.
 */
function reportSkippedFolders(
  folders: SkippedFolder[],
  failOn: FailOn,
  allowed: boolean
): void {
  if (folders.length === 0) return
  for (const { path, reason } of folders.slice(0, MAX_SKIPPED_SHOWN)) {
    core.info(`Skipped folder: ${shortened(path)}: ${shortened(reason)}`)
  }
  if (folders.length > MAX_SKIPPED_SHOWN) {
    core.info(`and ${folders.length - MAX_SKIPPED_SHOWN} more skipped folders`)
  }
  const count =
    folders.length === 1 ? '1 folder was' : `${folders.length} folders were`
  const message = `The analysis is incomplete: ${count} skipped`
  if (!allowed && Object.values(failOn).includes(true)) {
    core.setFailed(`${message}. Set allowSkippedFolders to true to accept that`)
  } else {
    core.warning(message)
  }
}

/**
 * Writes the job summary. The log and the outputs already have the results, so
 * a summary that cannot be written only warns.
 *
 * @param findings What the run found.
 */
async function writeSummary(findings: Findings): Promise<void> {
  try {
    core.summary.addRaw(summaryMarkdown(findings))
    await core.summary.write()
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    core.warning(`Could not write the job summary: ${reason}`)
  }
}

/**
 * The main function for the action.
 *
 * @param timing How long to wait for the analysis; the tests shorten it.
 * @returns Resolves when the action is complete.
 */
export async function run(timing?: Timing): Promise<void> {
  try {
    const connection = readConnection()
    const branch = core.getInput('branch')
    const projectName = core.getInput('projectName')
    // Read before anything starts: a value that is not a boolean throws.
    const failOn: FailOn = {
      critical: core.getBooleanInput('failOnCritical'),
      high: core.getBooleanInput('failOnHigh'),
      medium: core.getBooleanInput('failOnMedium'),
      low: core.getBooleanInput('failOnLow'),
      info: core.getBooleanInput('failOnInfo'),
      malicious: core.getBooleanInput('failOnMalicious')
    }
    const allowSkippedFolders = core.getBooleanInput('allowSkippedFolders')
    const codeqlLanguage = core.getInput('codeqlLanguage')
    assertBranchFits(branch)

    // The analyzer first, so one that cannot run fails before the project is looked up.
    const analyzer = await getAnalyzer(
      connection,
      core.getInput('analyzerName')
    )
    assertCodeQLLanguage(analyzer, codeqlLanguage)
    const projectId = await getProject(
      connection,
      core.getInput('serverUrl'),
      projectName
    )
    const analysisId = await startAnalysis(
      connection,
      projectId,
      analyzer,
      branch,
      codeqlLanguage
    )
    core.info(
      `Started analysis ${analysisId} of ${projectName} (project ${projectId}, branch ${branch}) with ${analyzer.name}`
    )
    const { notApplied, skippedFolders } = await waitForAnalysis(
      connection,
      projectId,
      analysisId,
      timing
    )
    if (notApplied) {
      core.warning(
        `${notApplied}. Excepted vulnerabilities may still be counted`
      )
    }

    const findings: Findings = {
      projectName,
      branch,
      analysisId,
      exceptionsPending: notApplied !== undefined,
      skippedFolders
    }

    // Without the workspaces nothing can be read, which must not pass.
    let workspaces: string[] | undefined
    try {
      workspaces = await getWorkspaces(
        connection,
        projectId,
        analysisId,
        timing
      )
    } catch (error) {
      fail(error)
    }
    // The run fails if either read does, but still reports the other one.
    if (workspaces) {
      for (const report of [reportVulnerabilities, reportMaliciousPackages]) {
        try {
          Object.assign(
            findings,
            await report(connection, projectId, analysisId, workspaces, failOn)
          )
        } catch (error) {
          fail(error)
        }
      }
    }
    reportSkippedFolders(skippedFolders, failOn, allowSkippedFolders)
    await writeSummary(findings)
  } catch (error) {
    fail(error)
  }
}
