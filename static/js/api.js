let onUnauth = () => {};
export const setUnauthHandler = (fn) => { onUnauth = fn; };
export async function api(method, path, body) {
  const res = await fetch('/api' + path, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'sse-journal' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/login')) onUnauth();
    throw Object.assign(new Error(data.error || 'request failed (' + res.status + ')'), { status: res.status });
  }
  return data;
}
