import {parseObservation} from './observation.mjs';

chrome.webRequest.onCompleted.addListener(async (details) => {
  const observation = parseObservation(details);
  if (!observation) return;
  try {
    await chrome.tabs.sendMessage(details.tabId, {type:'inspection', observation}, {frameId:0});
  } catch {
    // The originating tab may have closed or navigated before the receipt arrived.
  }
}, {urls:['http://n2sf-demo.test/*'], types:['xmlhttprequest']}, ['responseHeaders']);
