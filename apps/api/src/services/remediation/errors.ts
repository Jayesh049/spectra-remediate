/** A workflow rule was broken; carries the HTTP status and a stable code for the client. */
export class WorkflowError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'WorkflowError';
  }
}
