const AdmZip = require('adm-zip');
const fs = require('fs');
const path = require('path');

const samplesRoot = __dirname;
const samples = [
  ['vulnerable-mern', 'vulnerable-mern.zip'],
  ['vulnerable-mean', 'vulnerable-mean.zip'],
  ['vulnerable-dotnet', 'vulnerable-dotnet.zip'],
];

const outDir = path.join(samplesRoot, 'zips');
fs.mkdirSync(outDir, { recursive: true });

for (const [folder, zipName] of samples) {
  const zip = new AdmZip();
  zip.addLocalFolder(path.join(samplesRoot, folder));
  const out = path.join(outDir, zipName);
  zip.writeZip(out);
  console.log('Wrote', out);
}
