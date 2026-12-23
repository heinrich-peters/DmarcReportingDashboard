<?php
declare(strict_types=1);

function database(array $config): PDO
{
    foreach (['name', 'user', 'password'] as $key) {
        if (!isset($config[$key]) || !is_string($config[$key]) || $config[$key] === '') {
            throw new InvalidArgumentException('Incomplete database configuration');
        }
    }
    $socket = $config['socket'] ?? '';
    $host = $config['host'] ?? '';
    if (!is_string($socket) || !is_string($host)
        || ($socket !== '') === ($host !== '')
        || !preg_match('/^[a-zA-Z0-9_]+$/D', $config['name'])) {
        throw new InvalidArgumentException('Configure exactly one database socket or host');
    }
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 10,
    ];
    if ($socket !== '') {
        if (!str_starts_with($socket, '/') || preg_match('/[;\x00-\x1f]/', $socket)) {
            throw new InvalidArgumentException('Invalid database socket');
        }
        $transport = 'unix_socket=' . $socket;
    } else {
        if (!preg_match('/^[a-zA-Z0-9._:-]+$/D', $host) || strtolower($host) === 'localhost') {
            throw new InvalidArgumentException('Use a database DNS name or IP, not localhost');
        }
        $port = filter_var($config['port'] ?? '3306', FILTER_VALIDATE_INT, [
            'options' => ['min_range' => 1, 'max_range' => 65535],
        ]);
        $ca = $config['ssl_ca'] ?? '';
        if ($port === false || !is_string($ca) || !str_starts_with($ca, '/') || !is_readable($ca)) {
            throw new InvalidArgumentException('TCP access requires a valid port and readable ssl_ca');
        }
        $transport = 'host=' . $host . ';port=' . $port;
        $options[PDO::MYSQL_ATTR_SSL_CA] = $ca;
        $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
    }
    $db = new PDO(
        'mysql:' . $transport . ';dbname=' . $config['name'] . ';charset=utf8mb4',
        $config['user'], $config['password'], $options
    );
    if ($host !== '') {
        $cipher = $db->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'")->fetch();
        if (!$cipher || $cipher['Value'] === '') {
            throw new RuntimeException('Database TLS negotiation failed');
        }
    }
    $db->exec("SET SESSION time_zone='+00:00'");
    $db->exec('SET SESSION max_statement_time=10');
    return $db;
}
