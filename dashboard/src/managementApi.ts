export const SESSION_EXPIRED = 'n2sf-manager-session-expired';
let displayedOrganization: string | null = null;

export function setManagerOrganization(organization: string | null) {
  displayedOrganization = organization;
}

export async function managementFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const organization = displayedOrganization;
  const headers = new Headers(init.headers);
  if (organization) headers.set('X-N2SF-Manager-Organization', encodeURIComponent(organization));
  const response = await fetch(path, { ...init, headers, credentials: 'same-origin', cache: 'no-store' });
  if (response.status === 401 && !init.signal?.aborted && organization === displayedOrganization) {
    window.dispatchEvent(new Event(SESSION_EXPIRED));
  }
  return response;
}
