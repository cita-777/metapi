import { SiteApiEndpointRequestError } from '../services/siteApiEndpointService.js';

export type WebsocketTurnHistory = { input: unknown[]; complete: boolean };

// 重连前的上下文只存在于原上游。换地址、换通道或删掉 ID 都无法找回它。
export class PreviousResponseNotFoundError extends SiteApiEndpointRequestError {
  logged = false;

  constructor() {
    super('Previous response not found. Resend the full conversation without previous_response_id.', {
      status: 400, addressIndependent: true,
    });
  }

  readonly payload = {
    error: { type: 'invalid_request_error', code: 'previous_response_not_found', message: this.message },
  };
}

export function requireCompleteInput(history: WebsocketTurnHistory) {
  if (!history.complete) throw new PreviousResponseNotFoundError();
  return history.input;
}
