// Chrome owns the native connection. The proxy independently expires stale approvals.
function monitorSession(sample, update) {
  let port, retry, pendingSince = null, pendingChange = null;
  function complete(result) {
    const change = pendingChange;
    pendingChange = null;
    if (change) change.resolve(result);
  }
  function reconnect() {
    if (!retry) retry = setTimeout(() => { retry = null; connect(); }, 1500);
  }
  function disconnected(current) {
    if (port !== current) return;
    port = null;
    pendingSince = null;
    update({active:false});
    complete('link_lost');
    reconnect();
  }
  async function report() {
    if (!port) return connect();
    const current = port;
    if (pendingSince !== null) {
      if (Date.now() - pendingSince >= 6000) {
        current.disconnect();
        disconnected(current);
      }
      return;
    }
    pendingSince = Date.now();
    try {
      const message = await sample();
      if (current !== port) return;
      if (pendingChange) {
        if (message.state === 'ready') {
          message.admin = pendingChange.command;
          pendingChange.command = null;
        } else complete('link_lost');
      }
      current.postMessage(message);
    } catch {
      current.disconnect();
      disconnected(current);
    }
  }
  function connect() {
    if (port) return;
    try {
      const current = chrome.runtime.connectNative('com.n2sf.session');
      port = current;
      current.onMessage.addListener(message => {
        if (current !== port || pendingSince === null) return;
        pendingSince = null;
        update(message);
        if (pendingChange?.command === null) complete(message.admin_result || 'link_lost');
        else if (pendingChange) report();
      });
      current.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        disconnected(current);
      });
      report();
    } catch {
      port = null;
      pendingSince = null;
      update({active:false});
      reconnect();
    }
  }
  chrome.runtime.onInstalled.addListener(connect);
  chrome.runtime.onStartup.addListener(connect);
  chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name === 'recover' && !port) connect();
  });
  chrome.alarms.create('recover', {periodInMinutes:0.5});
  setInterval(report, 3000);
  connect();
  return function changeMode(action, password) {
    if (!port) return Promise.resolve('link_lost');
    if (pendingChange) return Promise.resolve('busy');
    return new Promise(resolve => {
      pendingChange = {command:{action, password}, resolve};
      if (pendingSince === null) report();
    });
  };
}
