<?php
require_once __DIR__ . '/version_utils.php';
$username = $_SESSION['username'] ?? '';
$role = $_SESSION['role'] ?? ($user['role'] ?? '');
$navPermissions = $_SESSION['permissions'] ?? [
    'password_generator' => true,
    'vault' => true,
    'crypt_share' => true,
    'secure_notes' => true,
    'totp' => true,
    'security_audit' => true,
];
if ($role === 'admin') {
    $navPermissions = [
        'password_generator' => true,
        'vault' => true,
        'crypt_share' => true,
        'secure_notes' => true,
        'totp' => true,
        'security_audit' => true,
    ];
}
?>
<nav class="navbar navbar-expand-lg navbar-dark bg-dark">
    <div class="container">
        <a class="navbar-brand" href="index.php">Dashboard</a>
        <span class="badge bg-secondary ms-1 align-middle" title="App-Version"><?= htmlspecialchars(get_app_version()) ?></span>
        <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
            <span class="navbar-toggler-icon"></span>
        </button>
        <div class="collapse navbar-collapse" id="navbarNav">
            <ul class="navbar-nav ms-auto">
                <?php if ($username !== ''): ?>
                <li class="nav-item">
                    <span class="nav-link text-white">Hello, <?= htmlspecialchars($username) ?> (<?= htmlspecialchars($role) ?>)</span>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['vault'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="vault.php">Tresor / Vault</a>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['password_generator'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="password_generator.php">Passwort-Generator</a>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['crypt_share'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="crypt_share.php">Crypt Share</a>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['secure_notes'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="secure_notes.php">Sichere Notizen</a>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['totp'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="totp_authenticator.php">2FA Authenticator</a>
                </li>
                <?php endif; ?>
                <?php if (!empty($navPermissions['security_audit'])): ?>
                <li class="nav-item">
                    <a class="nav-link" href="security_audit.php">Security Audit</a>
                </li>
                <?php endif; ?>
                <li class="nav-item">
                    <a class="nav-link" href="profile.php">Profile</a>
                </li>
                <li class="nav-item">
                    <a class="nav-link" href="mfa_setup.php">MFA Setup</a>
                </li>
                <?php if ($role === 'admin'): ?>
                <li class="nav-item">
                    <a class="nav-link" href="admin.php">Admin Panel</a>
                </li>
                <?php endif; ?>
                <li class="nav-item">
                    <form method="post" action="logout.php" class="d-inline m-0 p-0">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token'] ?? '') ?>">
                        <button type="submit" class="nav-link bg-transparent border-0 py-2 px-3 c-pointer">Logout</button>
                    </form>
                </li>
            </ul>
        </div>
    </div>
</nav>
