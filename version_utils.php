<?php

if (!function_exists('get_app_version')) {
    /**
     * Liest die aktuelle Anwendungsversion aus der Datei VERSION im Projektverzeichnis.
     */
    function get_app_version(?string $versionFile = null): string {
        $path = $versionFile ?? (__DIR__ . '/VERSION');
        if (is_file($path) && is_readable($path)) {
            $raw = trim((string)file_get_contents($path));
            if ($raw !== '' && preg_match('/^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$/', $raw)) {
                return str_starts_with($raw, 'v') ? $raw : 'v' . $raw;
            }
        }
        return 'v1.0.0';
    }
}
