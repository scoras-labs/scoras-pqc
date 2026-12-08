<?php

define('DB_HOST', 'db.example.com');
define('DB_USER', 'backoffice');
define('DB_PASSWORD', 'u33XzCLZtS7R');
define('PASSWORD_MIN_LENGTH', 12);

return [
    'host' => DB_HOST,
    'username' => DB_USER,
    'password' => DB_PASSWORD,
    'charset' => 'utf8mb4',
    'replica' => [
        'host' => 'replica.example.com',
        'username' => 'reports',
        'password' => '4b6r8ZnYnqrk',
    ],
    'mail' => [
        'smtp_host' => 'smtp.example.com',
        'smtp_user' => 'backoffice',
        'smtp_pass' => 'Z7DXSc6UNBD6',
    ],
    'api_token' => getenv('API_TOKEN'),
    'password_hint' => 'at least twelve characters',
];
