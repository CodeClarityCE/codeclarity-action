import { jest } from '@jest/globals'

/** A stubbed answer: a status and a JSON body. */
export interface Answer {
  status?: number
  body: unknown
}

/** An answer that never comes: the connection fails. */
export const UNREACHABLE: Answer = { status: 0, body: undefined }

/** One request the code under test sent. */
export interface Call {
  method: string
  path: string
  authorization: string | null
  body: unknown
}

/**
 * Replaces fetch with an API that answers by "METHOD /path", with the query if
 * a route names it, else without. A route with several answers gives them in order, then repeats the
 * last one.
 *
 * @param routes The answers by route.
 * @returns The requests received, filled as they arrive.
 */
export function stubApi(routes: Record<string, Answer | Answer[]>): Call[] {
  const calls: Call[] = []
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = new URL(String(input))
    const route = `${init?.method} ${url.pathname}`
    calls.push({
      method: init?.method ?? 'GET',
      path: url.pathname + url.search,
      authorization: new Headers(init?.headers).get('authorization'),
      body: init?.body ? JSON.parse(String(init.body)) : undefined
    })
    const found = routes[route + url.search] ?? routes[route]
    if (!found) throw new Error(`Unexpected request: ${route}`)
    const answer = Array.isArray(found)
      ? found.length > 1
        ? found.shift()!
        : found[0]
      : found
    if (answer === UNREACHABLE) {
      throw new TypeError('fetch failed', {
        cause: new Error('connect ECONNREFUSED')
      })
    }
    if (typeof answer.body === 'string') return new Response(answer.body)
    return new Response(JSON.stringify(answer.body), {
      status: answer.status ?? 200
    })
  })
  return calls
}
