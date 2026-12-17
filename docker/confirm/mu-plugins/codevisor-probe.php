<?php
/**
 * Plugin Name: Codevisor confirmation probe
 * Description: Inert oracle support. Records class names the autoloader is asked for (unserialize probe) and PHP fatals.
 */
spl_autoload_register(function ($class) {
    if (strncmp($class, 'Cvm_', 4) === 0) {
        $name = preg_replace('/[^A-Za-z0-9_\\\\]/', '', substr($class, 0, 128));
        @file_put_contents('/tmp/cvm-probe.log', $name . "\n", FILE_APPEND);
    }
});
register_shutdown_function(function () {
    $error = error_get_last();
    if ($error && in_array($error['type'], array(E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR), true)) {
        @file_put_contents('/tmp/cvm-php-errors.log', substr($error['message'], 0, 500) . ' in ' . $error['file'] . ':' . $error['line'] . "\n", FILE_APPEND);
    }
});
