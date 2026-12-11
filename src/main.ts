import * as core from '@actions/core'
import {
  assertBranchFits,
  getAnalyzer,
  getProject,
  getResult,
  startAnalysis,
  waitForAnalysis,
  type Connection,
  type Timing
} from './codeclarity.js'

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
    const failOn = {
      critical: core.getBooleanInput('failOnCritical'),
      high: core.getBooleanInput('failOnHigh'),
      medium: core.getBooleanInput('failOnMedium'),
      low: core.getBooleanInput('failOnLow'),
      info: core.getBooleanInput('failOnInfo')
    }
    assertBranchFits(branch)

    const projectId = await getProject(
      connection,
      core.getInput('serverUrl'),
      projectName
    )
    const analyzer = await getAnalyzer(
      connection,
      core.getInput('analyzerName')
    )
    const analysisId = await startAnalysis(
      connection,
      projectId,
      analyzer,
      branch
    )
    core.info(
      `Started analysis ${analysisId} of ${projectName} (project ${projectId}, branch ${branch}) with ${analyzer.name}`
    )
    await waitForAnalysis(connection, projectId, analysisId, timing)
    const result = await getResult(connection, projectId, analysisId)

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

    // Set outputs for other workflow steps to use
    core.setOutput('vulnerabilities', result)
  } catch (error) {
    // Fail the workflow run if an error occurs
    core.setFailed(error instanceof Error ? error.message : String(error))
  }
}
