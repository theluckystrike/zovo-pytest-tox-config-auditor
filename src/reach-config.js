'use strict';
module.exports = {
  prefix: 'zovoPytestTox',
  triesKey: 'zovoPytestTox.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPytestToxConfig', title: 'Audit Pytest and Tox config', command: 'zovoPytestTox.auditPytestToxConfig' },
    { id: 'diffPytestToxConfig', title: 'Compare two Python test configs', command: 'zovoPytestTox.diffPytestToxConfig' },
    { id: 'exportPytestToxInventory', title: 'Export Python test config report', command: 'zovoPytestTox.exportPytestToxInventory' },
  ],
};
