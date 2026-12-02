const assert = require('assert');

let mockVaultData = {
    dataset: { json: '{"csrfToken":"test_token_123","vaultId":42,"canUseCryptShare":true,"items":[{"id":1,"title":"Test Item","category":"Server","is_favorite":1}]}' },
    getAttribute: (attr) => (attr === 'data-json' ? '{"csrfToken":"test_token_123","vaultId":42,"canUseCryptShare":true,"items":[{"id":1,"title":"Test Item","category":"Server","is_favorite":1}]}' : null),
    textContent: ''
};

global.window = global;
global.document = {
    readyState: 'complete',
    getElementById: (id) => {
        if (id === 'vault-data') return mockVaultData;
        return null;
    },
    addEventListener: () => {}
};

const { VaultCrypto, VaultImportExport, initVaultUI, getCsrfToken, getRawVaultItems, getVaultId, getCanUseCryptShare } = require('./vault.js');

// Test initVaultUI reading data-json
initVaultUI();
assert.strictEqual(getCsrfToken(), 'test_token_123');
assert.strictEqual(getRawVaultItems().length, 1);
assert.strictEqual(getRawVaultItems()[0].title, 'Test Item');
assert.strictEqual(getRawVaultItems()[0].category, 'Server');
assert.strictEqual(getRawVaultItems()[0].is_favorite, 1);
assert.strictEqual(getVaultId(), 42);
assert.strictEqual(getCanUseCryptShare(), true);

// Test CSV Parser & Exporter
const sampleCsv = 'title,item_type,category,favorite,username,password,notes\r\n"GitHub, Inc.",password,Arbeit,1,alice,sec"ret,"https://github.com\nLine 2"';
const parsedCsv = VaultImportExport.parseCsvImport(sampleCsv);
assert.strictEqual(parsedCsv.length, 1);
assert.strictEqual(parsedCsv[0].title, 'GitHub, Inc.');
assert.strictEqual(parsedCsv[0].category, 'Arbeit');
assert.strictEqual(parsedCsv[0].is_favorite, 1);
assert.strictEqual(parsedCsv[0].payload.username, 'alice');
assert.strictEqual(parsedCsv[0].payload.secret, 'sec"ret');

// Test Keeper CSV without header row (standard Keeper CSV format: Folder,Title,Login,Password,Website Address,Notes,Shared Folder)
const keeperHeaderlessCsv = 'Arbeit\\Server,Prod SSH,admin@firma.de,TopSecret!123,https://ssh.firma.de,"Prod Zugang",\n,Amazon,alice@mail.de,AmzPass99,https://amazon.de,Privatkonto,Privat';
const parsedKeeperNoHeader = VaultImportExport.parseCsvImport(keeperHeaderlessCsv);
assert.strictEqual(parsedKeeperNoHeader.length, 2);
assert.strictEqual(parsedKeeperNoHeader[0].category, 'Arbeit / Server');
assert.strictEqual(parsedKeeperNoHeader[0].title, 'Prod SSH');
assert.strictEqual(parsedKeeperNoHeader[0].payload.username, 'admin@firma.de');
assert.strictEqual(parsedKeeperNoHeader[0].payload.secret, 'TopSecret!123');
assert.strictEqual(parsedKeeperNoHeader[0].payload.notes, 'https://ssh.firma.de\nProd Zugang');
assert.strictEqual(parsedKeeperNoHeader[1].category, 'Privat');
assert.strictEqual(parsedKeeperNoHeader[1].title, 'Amazon');
assert.strictEqual(parsedKeeperNoHeader[1].payload.username, 'alice@mail.de');
assert.strictEqual(parsedKeeperNoHeader[1].payload.secret, 'AmzPass99');

// Test Keeper CSV with German headers and semicolon delimiter
const keeperGermanSemicolonCsv = 'Ordner;Titel;Anmeldename;Passwort;Website-Adresse;Notizen\r\nFinanzen;Hausbank;konto123;BankGeheim!2;https://bank.de;Onlinebanking';
const parsedKeeperDe = VaultImportExport.parseCsvImport(keeperGermanSemicolonCsv);
assert.strictEqual(parsedKeeperDe.length, 1);
assert.strictEqual(parsedKeeperDe[0].category, 'Finanzen');
assert.strictEqual(parsedKeeperDe[0].title, 'Hausbank');
assert.strictEqual(parsedKeeperDe[0].payload.username, 'konto123');
assert.strictEqual(parsedKeeperDe[0].payload.secret, 'BankGeheim!2');
assert.strictEqual(parsedKeeperDe[0].payload.notes, 'https://bank.de\nOnlinebanking');

// Test Bitwarden JSON Parser
const sampleBitwarden = {
    folders: [{ id: 'f1', name: 'Finanzen' }],
    items: [
        {
            name: 'Online Banking',
            folderId: 'f1',
            favorite: true,
            notes: 'TAN Generator',
            login: {
                username: 'bank_user',
                password: 'bank_password',
                uris: [{ uri: 'https://bank.example' }]
            }
        }
    ]
};
const parsedBw = VaultImportExport.parseBitwardenJson(sampleBitwarden);
assert.strictEqual(parsedBw.length, 1);
assert.strictEqual(parsedBw[0].title, 'Online Banking');
assert.strictEqual(parsedBw[0].category, 'Finanzen');
assert.strictEqual(parsedBw[0].is_favorite, 1);
assert.strictEqual(parsedBw[0].payload.username, 'bank_user');
assert.strictEqual(parsedBw[0].payload.secret, 'bank_password');

// Test fallback reading data-json when dataset is undefined
mockVaultData = {
    dataset: undefined,
    getAttribute: (attr) => (attr === 'data-json' ? '{"csrfToken":"fallback_token","items":[]}' : null),
    textContent: ''
};
initVaultUI();
assert.strictEqual(getCsrfToken(), 'fallback_token');

