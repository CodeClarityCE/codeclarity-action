import {
  printable,
  shortened,
  type MaliciousPackage,
  type SkippedFolder,
  type VulnerabilityResult,
  type VulnerabilityStats
} from './codeclarity.js'

/** What a run found, for the job summary. A part that was not read is missing. */
export interface Findings {
  projectName: string
  branch: string
  analysisId: string
  /** Whether excepted vulnerabilities may still be counted. */
  exceptionsPending: boolean
  vulnerabilities?: {
    result: VulnerabilityResult
    /** How many workspaces could not be read. */
    unread: number
  }
  malicious?: { advisories: MaliciousPackage[]; unread: number }
  skippedFolders: SkippedFolder[]
}

/** How many rows a table or a list of the summary shows. */
const MAX_ROWS = 50

/** The columns of the vulnerability table, with the count each one shows. */
const COLUMNS: [string, keyof VulnerabilityStats][] = [
  ['Critical', 'number_of_critical'],
  ['High', 'number_of_high'],
  ['Medium', 'number_of_medium'],
  ['Low', 'number_of_low'],
  ['Info', 'number_of_none']
]

/**
 * Shows outside text as Markdown code. printable leaves no backtick, pipe or
 * line break in it, so it cannot end the code or the table cell.
 *
 * @param text The text, such as a workspace's name.
 * @returns The Markdown.
 */
const code = (text: string): string => `\`${printable(text)}\``

/**
 * Cuts rows to the ones the summary shows.
 *
 * @param rows Every row.
 * @param noun What the rows are, for the line that counts the others.
 * @returns The rows shown, and that line if some are left out.
 */
function firstRows(rows: string[], noun: string): string[] {
  if (rows.length <= MAX_ROWS) return rows
  const more = `And ${rows.length - MAX_ROWS} more ${noun}.`
  return [...rows.slice(0, MAX_ROWS), '', more]
}

/**
 * Says that a part of the summary misses some workspaces.
 *
 * @param unread How many workspaces could not be read.
 * @returns The lines, none when every workspace was read.
 */
function incomplete(unread: number): string[] {
  if (unread === 0) return []
  const noun = unread === 1 ? 'workspace' : 'workspaces'
  return ['', `**Incomplete:** ${unread} ${noun} could not be read.`]
}

/**
 * Writes the vulnerability counts of each workspace as a table.
 *
 * @param vulnerabilities The counts, if they were read.
 * @returns The Markdown lines.
 */
function vulnerabilityLines(
  vulnerabilities: Findings['vulnerabilities']
): string[] {
  const workspaces = Object.entries(vulnerabilities?.result.workspaces ?? {})
  if (!vulnerabilities || workspaces.length === 0) {
    return ['', 'They could not be read.']
  }
  const row = (name: string, stats: VulnerabilityStats): string =>
    `| ${[name, ...COLUMNS.map(([, count]) => stats[count])].join(' | ')} |`
  return [
    '',
    `| Workspace | ${COLUMNS.map(([title]) => title).join(' | ')} |`,
    `| --- |${' ---: |'.repeat(COLUMNS.length)}`,
    ...(workspaces.length > 1
      ? [row('**Total**', vulnerabilities.result.data)]
      : []),
    ...firstRows(
      workspaces.map(([name, stats]) => row(code(name), stats)),
      'workspaces'
    ),
    ...incomplete(vulnerabilities.unread)
  ]
}

/**
 * Lists the known malicious packages, each package version once.
 *
 * @param malicious The advisories, if they were read.
 * @returns The Markdown lines.
 */
function maliciousLines(malicious: Findings['malicious']): string[] {
  if (!malicious) return ['', 'They could not be read.']
  const { advisories, unread } = malicious
  const ids = new Map<string, string[]>()
  for (const advisory of advisories) {
    const name = `${advisory.AffectedDependency}@${advisory.AffectedVersion}`
    ids.set(name, [...(ids.get(name) ?? []), code(advisory.AdvisoryId)])
  }
  const packages = [...ids].map(
    ([name, found]) => `- ${code(name)}: ${found.join(', ')}`
  )
  const none = unread === 0 ? ['None.'] : ['None in the workspaces read.']
  return [
    '',
    ...(packages.length > 0 ? firstRows(packages, 'packages') : none),
    ...incomplete(unread)
  ]
}

/**
 * Lists the folders the analysis skipped.
 *
 * @param folders The folders.
 * @returns The Markdown lines, none without a skipped folder.
 */
function skippedLines(folders: SkippedFolder[]): string[] {
  if (folders.length === 0) return []
  const rows = folders.map(
    ({ path, reason }) => `- \`${shortened(path)}\`: \`${shortened(reason)}\``
  )
  return [
    '',
    '### Skipped folders',
    '',
    'The analysis is incomplete: these folders were not analyzed.',
    '',
    ...firstRows(rows, 'folders')
  ]
}

/**
 * Writes what a run found as Markdown.
 *
 * @param findings What the run found.
 * @returns The Markdown.
 */
export function summaryMarkdown(findings: Findings): string {
  const { projectName, branch, analysisId } = findings
  const lines = [
    '## CodeClarity',
    '',
    `Analysis ${code(analysisId)} of ${code(projectName)}, branch ${code(branch)}.`,
    ...(findings.exceptionsPending
      ? ['', 'Excepted vulnerabilities may still be counted.']
      : []),
    '',
    '### Vulnerabilities',
    ...vulnerabilityLines(findings.vulnerabilities),
    '',
    '### Known malicious packages',
    ...maliciousLines(findings.malicious),
    ...skippedLines(findings.skippedFolders)
  ]
  return `${lines.join('\n')}\n`
}
