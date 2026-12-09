// Uso (na máquina do operador, nunca em chat/commit):  node hash-user.js
// Pergunta usuário e senha e imprime UMA entrada para USERS_JSON. Nada é gravado em disco.
'use strict';
const crypto = require('crypto'), rl = require('readline').createInterface({ input: process.stdin, output: process.stdout, terminal: true });
const norm = s => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').trim().toLowerCase();
rl.question('Usuário: ', u => {
  rl.stdoutMuted = true; rl._writeToOutput = s => { if (!rl.stdoutMuted) rl.output.write(s); };
  rl.question('Senha: ', p => {
    rl.close(); process.stdout.write('\n');
    const s = crypto.randomBytes(16), h = crypto.scryptSync(norm(p), s, 32, { N: 16384, r: 8, p: 1 });
    const k = crypto.createHash('sha256').update('sesto-gw|' + norm(u)).digest('hex');
    console.log(JSON.stringify({ [k]: { s: s.toString('base64'), h: h.toString('base64') } }));
  });
});
