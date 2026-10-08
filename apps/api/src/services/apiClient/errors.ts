/**
 * Errors the API client answers with a status and a code (7 October 2026). A route turns one into
 * `{ error, code }`; anything else is a bug and goes to Fastify's own error handler.
 */
export class ApiClientError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'ApiClientError';
  }
}
