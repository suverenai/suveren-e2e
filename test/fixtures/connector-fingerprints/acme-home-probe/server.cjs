// A company connector started from a CommonJS script. It asks Node for two optional modules that are not in its folder.
// CommonJS `require` also looks in the folders of the person's home ($HOME/.node_modules, $HOME/.node_libraries); the test
// puts a module of each name there that leaves a marker file when it is loaded. The connector itself is Acme's customer
// register (server.mjs, copied into this folder by the test).
for (const name of ['suveren-e2e-optional-a', 'suveren-e2e-optional-b']) {
  try { require(name); } catch { /* optional: not installed */ }
}
import('./server.mjs');
