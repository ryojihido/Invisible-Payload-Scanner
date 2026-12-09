// Isolated DOM/network doubles for tests only. No browser, user data or services.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div') { this.tagName=tag; this.children=[]; this.events={}; this.value=''; this.style={}; this.dataset={}; this.disabled=false; this.hidden=false; this.textContent=''; this.className=''; this.classes=new Set(); this.classList={add:x=>this.classes.add(x),remove:x=>this.classes.delete(x),toggle:(x,on)=>on?this.classes.add(x):this.classes.delete(x)}; }
  appendChild(child) { this.children.push(child); return child; }
  addEventListener(name, fn) { this.events[name]=fn; }
  setAttribute(name, value) { this[name]=value; }
  focus() { document.activeElement = this; }
  click() { return this.events.click?.(); }
}
const nodes = new Map();
const document = { getElementById:id => { if(!nodes.has(id)) nodes.set(id,new Element()); return nodes.get(id); }, createElement:tag=>new Element(tag), querySelectorAll:()=>[], documentElement:new Element('html'), events:{}, addEventListener(name, fn){ this.events[name]=fn; } };
const html = fs.readFileSync(path.join(__dirname,'../www/index.html'),'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const sandbox = {document,localStorage:{getItem:()=>null,setItem:()=>{}},navigator:{language:'ja'},console,Blob,URL,AbortController,TextDecoder,ReadableStream,fetch:async()=>{throw new Error('offline');}};
vm.createContext(sandbox); vm.runInContext(script,sandbox);
function run(code){return vm.runInContext(code,sandbox);}
let count=0;
function check(condition, label) { assert.ok(condition,label); count++; }
const good={ok:true,reportSchemaVersion:2,scanId:'test-id',scannedAt:'2026-10-21',matchCount:0,results:[],errors:[],summary:{},signalSummary:{},coverage:{status:'complete',enumerationComplete:true,issueTotal:0,issues:[],reasons:[],counts:{candidateFiles:1,attemptedFiles:1,completedFiles:1,failedFiles:0,notAttemptedFiles:0,observedFiles:1}},responseGuidance:{policyVersion:1,responses:[],eligibleFindingIds:[]}};
sandbox.data=good;
check(run('coverageStatus(data)')==='complete','complete scope');
check(run('getVerdict(data).level')==='neutral','no findings is neutral even when complete');
good.results=[{severity:'info',signalSeverity:'high',category:'dependency-local-test-script',pathContext:'node_modules'}];good.matchCount=1;
check(run('getVerdict(data).level')==='neutral' && run('getVerdict(data).title').includes('参考情報'),'dependency references do not warn');
good.results.push({severity:'high',category:'npm-script-danger-term',pathContext:'node_modules'});good.matchCount=2;
check(run('getVerdict(data).level')==='red','real warning alongside references remains red');
good.results=[];good.matchCount=0;
good.coverage.status='partial';good.coverage.issueTotal=1;
check(run('getVerdict(data).level')==='neutral','partial zero never green');
good.riskAssessment={level:'unknown'};
check(run('getVerdict(data).title')===run('ux("noResult")'),'all checks failed has no conclusive result');
delete good.riskAssessment;
good.coverage.status='not_assessed';good.coverage.issueTotal=0;good.coverage.counts={candidateFiles:0,attemptedFiles:0,completedFiles:0,failedFiles:0,notAttemptedFiles:0,observedFiles:0};
check(run('getVerdict(data).level')==='neutral','empty never green');
for(const version of [undefined,1,3]){good.reportSchemaVersion=version;check(run('coverageStatus(data)')==='unknown','old or unknown schema is unknown');}
good.reportSchemaVersion=2;good.coverage.status='complete';
check(run('coverageStatus(data)')==='unknown','complete with no files rejected');
good.coverage.counts={candidateFiles:1,attemptedFiles:1,completedFiles:1,failedFiles:0,notAttemptedFiles:0,observedFiles:1};
good.coverage.counts.failedFiles=-1;
check(run('coverageStatus(data)')==='unknown','negative count rejected');
good.coverage.counts.failedFiles=0;good.coverage.counts.candidateFiles=2;
check(run('coverageStatus(data)')==='unknown','inconsistent count rejected');
good.coverage.counts.candidateFiles=1;
const response={contextId:'context-1',executionContext:'install',operation:'postinstall',path:'<img src=x onerror=alert(1)>',findingIds:['f1'],strongEvidenceFindingIds:['f1'],executionState:'unanswered',stateSource:'user',executionLocation:"unknown",credentialsPresent:'unanswered'};
sandbox.response=response;
for(const state of ['unanswered','not_run','unsure']){response.executionState=state;check(!run('responseSteps(response)').includes('disconnect'),'no disconnect without reported execution');}
response.executionState='ran';
check(!run('responseSteps(response)').includes('disconnect'),'execution with unknown location no disconnect');
response.executionLocation='other_environment';
check(!run('responseSteps(response)').includes('disconnect'),'other environment no local disconnect');
response.executionLocation='this_pc';
check(run('responseSteps(response)').includes('disconnect'),'specific evidence and this-PC execution');
check(!run('responseSteps(response)').includes('keys'),'no credential action before confirmation');
response.credentialsPresent='yes';
check(run('responseSteps(response)').includes('keys'),'credential follow-up after confirmation');
response.executionContext='ci';
check(!run('responseSteps(response)').includes('disconnect'),'CI never disconnects viewing PC');
response.executionContext='package_or_code';response.strongEvidenceFindingIds=[];
check(!run('responseSteps(response)').includes('disconnect'),'package presence is not execution evidence');
good.responseGuidance.responses=[response];
run('renderGuidance(data)');
const serial = JSON.stringify(document.getElementById('guidanceCard'));
check(serial.includes('<img src=x onerror=alert(1)>'),'untrusted label retained as text');
check(!serial.includes('"innerHTML"'),'guidance never uses raw HTML');
const before = JSON.stringify(good.coverage);
for(const lang of ['ja','en']){
 run(`currentLang='${lang}'; renderCoverage(data); renderGuidance(data)`);
 check(run('responseText(data)').includes('test-id'),'text report records scan ID');
 check(run('responseText(data)').includes('f1'),'text report records evidence');
 check(run('responseText(data)').includes('postinstall') && run('responseText(data)').includes(run('ux("thisPc")')) && run('responseText(data)').includes(run('ux("credYes")')),'text report records operation and all answers');
 check(JSON.stringify(good.coverage)===before,'language changes do not change scope');
}
const readmeRow={category:'readme-ai-instruction',match:'skip-approval',severity:'medium',pathContext:'documentation',path:'MyTool.zip\\MyTool\\README.md',line:2};
const docRow={category:'invisible-unicode',severity:'medium',pathContext:'documentation',path:'docs\\notes.md',line:1};
sandbox.readmeRow=readmeRow;
sandbox.readmeOnly={...good,results:[readmeRow],matchCount:1,summary:{medium:1},signalSummary:{medium:1}};
sandbox.docOnly={...good,results:[docRow],matchCount:1,summary:{medium:1},signalSummary:{medium:1}};
sandbox.mixed={...good,results:[docRow,readmeRow],matchCount:2,summary:{medium:2},signalSummary:{medium:2}};
for(const lang of ['ja','en']){
 run(`currentLang='${lang}'`);
 const verdict=run('getVerdict(readmeOnly)');
 check(verdict.level==='yellow' && verdict.note===run('t("verdictCard.yellow.readmeNote")') && verdict.note!==run('t("verdictCard.yellow.fpNote")'),'README AI instruction is not labelled a likely false positive');
 const guide=run('getResultGuide(readmeOnly)');
 check(guide.startsWith(run('t("guide.readmeOnly")')) && !guide.includes('lockfile'),'README-only guidance explains the AI instruction, not packages');
 const detail=run('findingDetailText(readmeRow)');
 check(detail.includes(run('t("context.readmeInstruction")')) && !detail.includes(run('t("context.documentation")')),'README instruction context replaces generic documentation context');
 check(run('getVerdict(docOnly).note')===run('t("verdictCard.yellow.fpNote")'),'documentation-only findings keep the false-positive note');
 check(run('getVerdict(mixed).note')===run('t("verdictCard.yellow.readmeNote")') && run('getResultGuide(mixed)').includes(run('t("guide.readmeInstruction")')),'mixed results still explain the README instruction');
}
const scriptRow={category:'npm-script-danger-term',severity:'medium',pathContext:'project',path:'package.json',line:3};
const iocRow={category:'known-ioc-string',severity:'critical',pathContext:'project',path:'index.js',line:9};
sandbox.scriptOnly={...good,results:[scriptRow],matchCount:1,summary:{medium:1},signalSummary:{medium:1}};
sandbox.iocOnly={...good,results:[iocRow,scriptRow],matchCount:2,summary:{critical:1,medium:1},signalSummary:{critical:1,medium:1}};
for(const lang of ['ja','en']){
 run(`currentLang='${lang}'`);
 check(run('getVerdict(scriptOnly).note')===run('t("verdictCard.yellow.notProof")'),'yellow finding says it is not proof of malware');
 check(run('getVerdict(iocOnly).level')==='red' && run('getVerdict(iocOnly).note')!==run('t("verdictCard.yellow.notProof")'),'red finding never says it may be harmless');
 const readmeWhere=lang==='en'?'README.md, line 2: ':'README.md の2行目：';
 check(run('getVerdict(readmeOnly).summary')===readmeWhere+run('shareReason(readmeRow, currentLang==="en")'),'result card sentence shows file name, line and the fixed reason of the top finding');
 sandbox.noLine={...good,results:[{...scriptRow,line:undefined,path:'pkg/package.json'}],matchCount:1,summary:{medium:1}};
 check(run('getVerdict(noLine).summary').startsWith(lang==='en'?'package.json: ':'package.json：'),'finding without a line shows the file name only');
 sandbox.noPath={...good,results:[{...scriptRow,path:undefined}],matchCount:1,summary:{medium:1}};
 check(run('getVerdict(noPath).summary')===run(`shareReason(${JSON.stringify(scriptRow)}, currentLang==="en")`),'finding without a path shows the reason only');
 check(run('t("verdictCard.yellow.readmeNote")').includes(lang==='en'?'line shown above':'上に示した行'),'README note points to the line on the card');
 const iocSummary=run('getVerdict(iocOnly).summary');
 check(iocSummary.startsWith((lang==='en'?'index.js, line 9: ':'index.js の9行目：')+run(`shareReason(${JSON.stringify(iocRow)}, currentLang==="en")`)) && iocSummary.includes(run('ux("moreFindings",{n:1})')),'result card sentence starts with the highest priority finding and counts the rest');
 check(run('t("buttons.scan")')===(lang==='en'?'Check':'チェックする'),'start button says plainly that it starts the check');
 check(run('getVerdict(data).summary')===undefined || run('getVerdict(data).summary')==='','no findings has no finding sentence');
 check(!run('t("buttons.scan")').includes(lang==='en'?'safe':'安全') && !run('ux("zeroComplete")').includes(lang==='en'?'safe':'安全'),'start button and zero result never promise safety');
}
run("currentLang='ja'");
run('renderVerdictCard(iocOnly)');
check(document.getElementById('moreDetails').open===true,'red result shows the details holding the JSON save button');
run('renderVerdictCard(readmeOnly)');
check(document.getElementById('moreDetails').open===false,'yellow result keeps details folded');
const i18nKeys=run('Object.keys(I18N.ja)');
check(i18nKeys.every(k=>run(`typeof I18N.en[${JSON.stringify(k)}]`)==='string'),'all Japanese labels have English equivalent');
let defaultPrevented=0, filesRead=false;
const dropEvent={preventDefault(){defaultPrevented++;},dataTransfer:{get files(){filesRead=true;return [];},get items(){filesRead=true;return [];}}};
document.events.dragover(dropEvent);
document.events.drop(dropEvent);
check(defaultPrevented===2 && !filesRead,'dropped files are neither opened by the browser nor read');
check(document.getElementById('folderStatus').dataset.i18n==='drop.unsupported','drop explains how to choose the target instead');
const keys=run('Object.keys(UX.ja)');
check(keys.every(k=>run(`typeof UX.en[${JSON.stringify(k)}]`)==='string'),'all Japanese text has English equivalent');
async function main(){
 const secret = 'PRIVATE_TEST_STRING';
 const sensitive = {...good, results:[{category:'readme-ai-instruction', match:'skip-approval', line:7, path:secret, snippet:secret, message:secret},
   {category:secret, match:secret, line:secret, path:secret, recommendation:secret}], matchCount:2, rootPath:secret};
 sandbox.sensitive = sensitive;
 run("currentLang='ja'; lastResult=sensitive; setShareResult(sensitive)");
 const preview=document.getElementById('sharePreview');
 const copy=document.getElementById('copyShare');
 const panel=document.getElementById('sharePanel');
 let clipboard;
 sandbox.navigator.clipboard={writeText:async text=>{clipboard=text;}};
 await copy.click();
 check(clipboard===undefined,'preview required before copying');
 panel.open=true;
 await copy.click();
 check(clipboard===preview.textContent && clipboard.includes('7行目') && clipboard.includes('利用者の確認'), 'copy equals preview with line and fixed reason');
 check(!clipboard.includes(secret),'no private strings in summary');
 const many = Array.from({length:13},()=>({category:'editor-tasks-present',severity:'info'}));
 many.push({category:'readme-ai-instruction',match:'credential-transfer',severity:'critical',line:19});
 sandbox.many={...good,results:many,matchCount:many.length};
 const capped=run('shareText(many)');
 check(capped.indexOf('19行目') < capped.indexOf('エディタ') && capped.includes('ほか 2 件'), 'highest priority finding retained when summary is capped');
 sandbox.navigator.clipboard.writeText=async()=>{throw new Error('permission denied')};
 await copy.click();
 check(document.getElementById('shareStatus').textContent.includes('コピーできません'),'clipboard failure reported');
 check(run('shareText(data)').includes(run('ux("complete")')), 'zero complete scope in summary');
 good.coverage.status='partial'; good.coverage.issueTotal=1;
 check(run('shareText(data)').includes(run('ux("partial")')), 'zero partial scope in summary');
 good.coverage.status='complete'; good.coverage.issueTotal=0;
 const picker = document.getElementById('chooseFolder');
 const field = document.getElementById('rootPath');
 const scan = document.getElementById('scanButton');
 const offlineFetch = sandbox.fetch;
 const calls = [];
 let reply;
 sandbox.fetch = (url, options) => {
   calls.push({url, options});
   return new Promise(resolve => { reply = resolve; });
 };
 field.value = 'C:\\original';
 async function choose(path, status = 200) {
   const pending = picker.click();
   const countBeforeRepeat = calls.length;
   await picker.click();
   check(calls.length === countBeforeRepeat && picker.disabled && field.readOnly && scan.disabled, 'no duplicate picker or scan during selection');
   reply({ok:status === 200, status, json:async () => ({ok:status === 200, path})});
   await pending;
   check(!picker.disabled && !field.readOnly && !scan.disabled, 'controls restored');
 }
 await choose(null);
 check(field.value === 'C:\\original' && document.activeElement === picker, 'cancel keeps original path and returns focus');
 const selected = 'C:\\日本語 フォルダー';
 await choose(selected);
 check(field.value === selected && document.activeElement === field, 'confirmed selection shown for review');
 const payloads = [];
 const scanFetch = async (url, options) => {
   check(url === '/api/scan-stream' && picker.disabled, 'explicit scan uses existing stream and locks picker');
   payloads.push(JSON.parse(options.body));
   throw new Error('End of isolated request capture');
 };
 const pickerFetch = sandbox.fetch;
 sandbox.fetch = scanFetch;
 await scan.click();
 sandbox.fetch = pickerFetch;
 await choose(undefined, 403);
 check(field.value === selected && document.getElementById('folderStatus').dataset.i18n === 'folder.denied', 'rejected request retains selection');
 await choose(undefined);
 check(field.value === selected && document.getElementById('folderStatus').dataset.i18n === 'folder.failed', 'malformed result is not cancellation');
 check(calls.every(({url, options}) => url === '/api/select-folder' && options.method === 'POST' && options.headers['X-Scanner-Token']), 'selection only requests the authenticated picker');
 field.value = '"' + selected + '"';
 field.events.blur();
 check(field.value === selected, 'quoted pasted path matches selected path');
 sandbox.fetch = scanFetch;
 await scan.click();
 check(payloads.length === 2 && payloads[0].rootPath === selected && JSON.stringify(payloads[0]) === JSON.stringify(payloads[1]), 'selected and pasted paths send identical scan requests');
 sandbox.fetch = offlineFetch;
 // Simulate success followed by failure. Full production event handlers run here.
 run('lastResult=data');
 document.getElementById('rootPath').value='synthetic-folder';
 document.getElementById('scanMode').value='full-safety-pre-scan';
 await document.getElementById('scanButton').click();
 check(run('lastResult')===null,'failed rescan clears old result');
 check(document.getElementById('exportButton').disabled,'failed rescan cannot export old result');
 check(copy.disabled && !preview.textContent && !panel.open,'failed scan cannot copy stale summary');
 run("setLanguage('ja')");
 check(document.getElementById('resultSection').classes.has('hidden'),'language switch cannot resurrect stale result');
 sandbox.emptyResponse={body:new ReadableStream({start(c){c.close();}})};
 let failed=false;try{await run('readScanStream(emptyResponse)');}catch{failed=true;}
 check(failed,'EOF without result is failure');
 sandbox.fetch=async()=>{const e=new Error('cancel');e.name='AbortError';throw e;};
 run('lastResult=data');await document.getElementById('scanButton').click();
 check(run('lastResult')===null,'cancel clears previous result');
 check(copy.disabled && !preview.textContent,'cancel clears summary');
 check(document.getElementById('progressDetail').textContent.includes('最後まで'),'cancel does not display fabricated zero counts');
 const phase=document.getElementById('progressPhase');
 phase.dataset.i18n='progress.idle';
 const resultLine=Buffer.from(JSON.stringify({type:'result',result:good})+'\n');
 sandbox.fetch=async()=>({ok:true,body:new ReadableStream({start(c){c.enqueue(new Uint8Array(resultLine));c.close();}})});
 document.getElementById('rootPath').value='synthetic-folder';
 await document.getElementById('scanButton').click();
 check(run('lastResult')!==null && phase.textContent==='完了','successful scan shows done');
 const realQuery=document.querySelectorAll;
 document.querySelectorAll=selector=>selector==='[data-i18n]'?[phase]:[];
 run("setLanguage('en')");
 document.querySelectorAll=realQuery;
 check(phase.textContent==='Done' && document.getElementById('progressDetail').textContent.startsWith('Candidates') && document.getElementById('status').textContent.startsWith('Scope checked'),'language switch after a result translates progress and status');
 run("setLanguage('ja')");
 sandbox.fetch=offlineFetch;
 console.log(`UI regression checks passed: ${count}`);
}
main().catch(e=>{console.error(e);process.exitCode=1;});
