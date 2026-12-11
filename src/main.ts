import * as core from '@actions/core'
import {
  getAnalyzer,
  getProject,
  getResult,
  startAnalysis,
  waitForAnalysis,
  type Connection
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
 * @returns Resolves when the action is complete.
 */
export async function run(): Promise<void> {
  try {
    const connection = readConnection()
    const branch = core.getInput('branch')
    const projectName = core.getInput('projectName')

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
      `Started analysis ${analysisId} of ${projectName} (${branch}) with ${analyzer.name}`
    )
    await waitForAnalysis(connection, projectId, analysisId)
    const result = await getResult(connection, projectId, analysisId)

    const severityLevels = [
      {
        key: 'critical',
        count: result.data.number_of_critical,
        fail: core.getInput('failOnCritical') === 'true'
      },
      {
        key: 'high',
        count: result.data.number_of_high,
        fail: core.getInput('failOnHigh') === 'true'
      },
      {
        key: 'medium',
        count: result.data.number_of_medium,
        fail: core.getInput('failOnMedium') === 'true'
      },
      {
        key: 'low',
        count: result.data.number_of_low,
        fail: core.getInput('failOnLow') === 'true'
      },
      {
        key: 'none',
        count: result.data.number_of_none,
        fail: core.getInput('failOnNone') === 'true'
      }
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
    if (error instanceof Error) core.setFailed(error.message)
  }
}
