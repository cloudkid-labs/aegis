// Keep the deployed class name (and its stored data). Old alarms no longer mutate history.
export class ScanCoordinator {
  async alarm(): Promise<void> {}
  async fetch(): Promise<Response> { return new Response('Legacy execution retired', {status: 410}); }
}
