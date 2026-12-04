const assert=require('node:assert/strict');
const {makePAC,applyPAC,clearOwnedPAC,proxyEvidence}=require('../extension/pac.js');
(async()=>{
 const base={levelOfControl:'controllable_by_this_extension',value:{mode:'system'}};
 let cfg=structuredClone(base), sets=0, clears=0, bad=false;
 global.chrome={proxy:{settings:{get:async()=>structuredClone(cfg),set:async({scope,value})=>{assert.equal(scope,'regular_only');sets++;cfg={levelOfControl:'controlled_by_this_extension',value:structuredClone(value)};if(bad)cfg.value.pacScript.mandatory=false;},clear:async({scope})=>{assert.equal(scope,'regular_only');clears++;cfg=structuredClone(base);}}}};
 const lab=makePAC(['n2sf-protected.test'],28992);
 assert.equal(proxyEvidence(cfg,lab).pacMatches,false);
 await applyPAC(lab,'system');assert.deepEqual(proxyEvidence(cfg,lab),{levelOfControl:'controlled_by_this_extension',mode:'pac_script',mandatory:true,pacMatches:true});
 await clearOwnedPAC(makePAC());assert.equal(clears,0);assert.equal(proxyEvidence(cfg,lab).pacMatches,true);
 await clearOwnedPAC(lab);assert.deepEqual(cfg,base);assert.equal(clears,1);
 cfg={levelOfControl:'not_controllable',value:{mode:'system'}};await assert.rejects(applyPAC(lab,'system'));assert.equal(sets,1);
 cfg={levelOfControl:'controllable_by_this_extension',value:{mode:'fixed_servers'}};await assert.rejects(applyPAC(lab,'fixed_servers'));assert.equal(sets,1);
 cfg=structuredClone(base);bad=true;await assert.rejects(applyPAC(lab,'system'),/PAC installation failed/);assert.deepEqual(cfg,base);assert.equal(clears,2);
 assert.throws(()=>makePAC(["x'"],28992));assert.throws(()=>makePAC(['n2sf-protected.test'],0));
 console.log('PASS: mocked Chrome API: apply/readback, owned clear, foreign PAC preservation, managed and existing proxy rejection, failed readback rollback, invalid inputs');
})().catch(e=>{console.error(e);process.exitCode=1;});
