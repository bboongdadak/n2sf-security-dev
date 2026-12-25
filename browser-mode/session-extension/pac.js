// Embedded by the launcher. It remains in effect when the extension is removed.
function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\.$/, '');
  if (host === 'n2sf-guard.invalid' || host === 'chatgpt.com' || /\.chatgpt\.com$/.test(host)) {
    return 'PROXY 127.0.0.1:28881';
  }
  return 'DIRECT';
}
