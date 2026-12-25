// Detached inputs and picker APIs do not dispatch a click through the document.
// Only request a picker here. Files and the approval channel stay in guard.js.
(() => {
  'use strict';
  // Only an explicit administrator pause cancels interception.
  const intercept=()=>window.dispatchEvent(new Event('n2sf:attachment-picker',{cancelable:true}));
  const input=HTMLInputElement.prototype;
  for(const method of ['click','showPicker']) {
    const original=input[method];
    if(!original)continue;
    Object.defineProperty(input,method,{configurable:true,writable:true,value:function(...args){
      if(this.type==='file'&&!this.disabled&&intercept())return;
      return original.apply(this,args);
    }});
  }
  const open=window.showOpenFilePicker;
  if(open)window.showOpenFilePicker=function(...args){
    if(intercept())return Promise.reject(new DOMException('File selection cancelled','AbortError'));
    return open.apply(this,args);
  };
})();
