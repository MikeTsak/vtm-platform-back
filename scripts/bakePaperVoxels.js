// scripts/bakePaperVoxels.js
//
// Copies the Haven game's Voxel figures that the Σοφοκλέους Street Journal's photos use
// (services/snowPaperArt.js) out of front/public/voxels into one small file the API can read:
// back/assets/paper/voxels.json, { name: { fw, fh, ay, f: { 'd<dir>p<pose>': base64 PNG } } }.
// The back is deployed without the front's files, so the frames travel with it.
// Rerun after the voxels are rebaked:  node scripts/bakePaperVoxels.js
const fs = require('fs');
const path = require('path');
const sharp = require('sharp');

const SRC = path.join(__dirname, '..', '..', 'front', 'public', 'voxels');
const OUT = path.join(__dirname, '..', 'assets', 'paper', 'voxels.json');

// The cast: [names, dirs, poses]. Dirs: 0 faces the camera, 4 the back, 1/7 three-quarters, 2/6 sides.
// Poses (manifest order): 0 idle, 3 work, 5 dance (arms up), 7 talk, 11 rest.
const CROWD = ['ventrue', 'brujah', 'toreador', 'tremere', 'nosferatu', 'malkavian', 'gangrel', 'lasombra', 'hecata',
  'ministry', 'banuhaqim', 'ravnos', 'salubri', 'tzimisce', 'caitiff', 'thinblood', 'koutsavlos', 'hunter', 'priest'];
const CAST = [
  [CROWD, [0, 1, 2, 4, 6, 7], [0, 5, 7]],
  [['periptero', 'telonio', 'scrooge', 'midas', 'santa', 'karagiozis', 'snowman'], [0, 1, 2, 6, 7], [0, 3, 5, 7]],
];

(async () => {
  const man = JSON.parse(fs.readFileSync(path.join(SRC, 'manifest.json'), 'utf8'));
  const out = {};
  for (const [names, dirs, poses] of CAST) {
    for (const n of names) {
      const c = man.creatures[n];
      if (!c) throw new Error(`no voxel "${n}" in the manifest`);
      const sheet = await sharp(path.join(SRC, `${n}.${man.ext || 'webp'}`)).png().toBuffer();
      const f = {};
      for (const d of dirs) {
        for (const p of poses) {
          const png = await sharp(sheet).extract({ left: d * man.fw, top: p * c.fh, width: man.fw, height: c.fh }).png({ compressionLevel: 9, palette: true }).toBuffer();
          // a few sheets leave a cell blank (talk seen from behind): skip it, voxel() falls back to the idle pose
          if ((await sharp(png).stats()).channels[3]?.max === 0) continue;
          f[`d${d}p${p}`] = png.toString('base64');
        }
      }
      out[n] = { fw: man.fw, fh: c.fh, ay: c.ay, f };
    }
  }
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(out));
  console.log(`${Object.keys(out).length} voxels, ${(fs.statSync(OUT).size / 1024).toFixed(0)} KB -> ${OUT}`);
})();
