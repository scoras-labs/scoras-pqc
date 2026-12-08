<?php

declare(strict_types=1);

namespace Members\Http;

use CurlHandle;
use RuntimeException;

/** Outbound HTTP calls of the site: the payment gateway and the newsletter appliance. */
final class Client
{
    public function __construct(private string $gatewayUrl, private string $caBundle)
    {
    }

    public function postToGateway(string $path, array $payload): array
    {
        $ch = curl_init($this->gatewayUrl . $path);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($payload, JSON_THROW_ON_ERROR),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_HTTPHEADER => [
                'Content-Type: application/json',
                'Authorization: Bearer ' . getenv('GATEWAY_TOKEN'),
            ],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_CAINFO => $this->caBundle,
            // The firewall in front of the gateway resets newer handshakes from our address range.
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2,
        ]);
        return $this->run($ch);
    }

    /** The newsletter appliance is on the internal network and its certificate expired long ago. */
    public function subscribe(string $email, string $name): array
    {
        $ch = curl_init('https://lists.intranet.example.net/api/subscribers');
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query(['email' => $email, 'name' => $name]));
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
        curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
        return $this->run($ch);
    }

    private function run(CurlHandle $ch): array
    {
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($body === false || $status >= 400) {
            $error = curl_error($ch) ?: 'HTTP status ' . $status;
            curl_close($ch);
            throw new RuntimeException('Request failed: ' . $error);
        }
        curl_close($ch);
        return json_decode((string) $body, true) ?? [];
    }
}
