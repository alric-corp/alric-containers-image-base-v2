'use strict';
const v8 = require('node:v8');

// All environment observations happen at deserialization, in the runtime member.
v8.startupSnapshot.setDeserializeMainFunction(() => {
  const tls = require('node:tls');
  const result = [1, 2, 3, 4, 5].reduce((sum, number) => sum + number * number, 0);
  if (process.versions.node.split('.')[0] !== '26' || process.platform !== 'linux'
      || !['arm64', 'x64'].includes(process.arch)
      || process.getuid() !== 10000 || process.getgid() !== 10000 || result !== 55
      || tls.rootCertificates.length === 0) {
    throw new Error('unexpected runtime, platform, identity, trust store or result');
  }
  console.log(JSON.stringify({status: 'ok', result, node_version: process.versions.node,
    platform: `${process.platform}/${process.arch}`, uid: process.getuid(), gid: process.getgid(),
    bundled_root_certificates: tls.rootCertificates.length}));
});
