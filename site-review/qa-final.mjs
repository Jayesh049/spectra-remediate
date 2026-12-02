import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const EXE = process.env.QA_CHROME || path.join(os.homedir(), 'AppData/Local/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-win64/chrome-headless-shell.exe');
const b=await chromium.launch(fs.existsSync(EXE)?{executablePath:EXE}:{});
// desktop hero at the settle
const c=await b.newContext({viewport:{width:1440,height:900}});
const p=await c.newPage();
await p.goto('http://127.0.0.1:8100',{waitUntil:'load'});
await p.waitForTimeout(2600);
await p.evaluate(()=>{const h=document.querySelector('.hero');window.scrollTo({top:Math.round(0.95*(h.offsetHeight-innerHeight)),behavior:'instant'})});
await p.waitForTimeout(1400);
await p.screenshot({path:'site-review/shots/FINAL-hero-settle.png'});
await c.close();
// phone, full page
const c2=await b.newContext({viewport:{width:390,height:844},hasTouch:true});
const p2=await c2.newPage();
await p2.goto('http://127.0.0.1:8100',{waitUntil:'load'});
await p2.waitForTimeout(1600);
await p2.evaluate(async()=>{const e=document.body.scrollHeight;for(let y=0;y<=e;y+=400){window.scrollTo({top:y,behavior:'instant'});await new Promise(r=>setTimeout(r,90));}window.scrollTo({top:0,behavior:'instant'});});
await p2.waitForTimeout(1200);
await p2.screenshot({path:'site-review/shots/FINAL-phone-full.png',fullPage:true});
await c2.close();
await b.close();
console.log('final shots written');
