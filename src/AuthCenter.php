<?php

namespace Hokibgs\AuthCenter;

/**
 * Client for the SMB Auth Center API.
 *
 * Applications log users in here. Registering, changing passwords, deleting
 * accounts, 2FA and managing users can only be done in the Auth Center
 * itself.
 *
 * Every response is the API's JSON as an object: code, success, message,
 * data (and errors for validation errors). Check $response->success.
 */
class AuthCenter
{
    protected const CIPHER = 'AES-256-CBC';

    /** Header that carries the end user's IP address to the Auth Center. */
    public const USER_IP_HEADER = 'x-auth-ip';

    /** Where the end user's IP is looked for, in this order (first valid public IP wins). */
    protected const USER_IP_SOURCES = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'REMOTE_ADDR',
    ];

    protected string $apiUrl;
    protected string $clientId;
    protected string $key;
    protected int $timeout;
    protected bool $verifySsl = false;

    protected ?string $token = null;
    protected ?string $userIp = null;
    protected array $additionalHeaders = [];

    public function __construct(string $apiUrl, string $clientId, string $clientSecret, int $timeout = 30)
    {
        $this->apiUrl = rtrim($apiUrl, '/');
        $this->clientId = $clientId;
        $this->key = md5($clientSecret);
        $this->timeout = max(1, $timeout);
    }

    /* ------------------------------------------------------------------
     | Settings
     * ------------------------------------------------------------------ */

    /** The user's token from login, for requests made on the user's behalf. */
    public function setToken(?string $token): self
    {
        $this->token = $token;

        return $this;
    }

    /**
     * The end user's IP address, sent as the x-auth-ip header. Set it when
     * your framework knows the real IP better (e.g. Laravel's
     * $request->ip() behind trusted proxies). Without it the IP is taken from
     * CF-Connecting-IP, X-Forwarded-For, X-Real-IP or REMOTE_ADDR.
     */
    public function setUserIp(?string $ip): self
    {
        $this->userIp = $ip;

        return $this;
    }

    /** Extra headers sent with every request, e.g. ['X-My-App' => 'value']. */
    public function setHeaders(array $headers): self
    {
        $this->additionalHeaders = $headers;

        return $this;
    }

    /** Seconds before a request to the Auth Center is abandoned. */
    public function setTimeout(int $seconds): self
    {
        $this->timeout = max(1, $seconds);

        return $this;
    }

    /** SSL certificate verification is off by default; pass true to turn it on. */
    public function setVerifySsl(bool $verify): self
    {
        $this->verifySsl = $verify;

        return $this;
    }

    /* ------------------------------------------------------------------
     | Login
     * ------------------------------------------------------------------ */

    /**
     * Check the email and password.
     *
     * On success data is the logged-in user (with data->token). Users who
     * have not set up 2FA in the Auth Center yet are refused (403): show them
     * $response->message.
     *
     * @param  array  $extra  other fields, e.g. captcha_token and captcha when
     *                        the Auth Center requires a captcha for this app
     */
    public function login(string $email, string $password, array $extra = []): object
    {
        return $this->request('POST', '/auth/login', ['email' => $email, 'password' => $password] + $extra, ['password']);
    }

    /* ------------------------------------------------------------------
     | Account
     * ------------------------------------------------------------------ */

    /** The user's profile, role and permissions in this application. */
    public function getProfile(string $email): object
    {
        return $this->get('/account/profile', ['email' => $email]);
    }

    /* ------------------------------------------------------------------
     | Generic requests
     * ------------------------------------------------------------------ */

    public function get(string $path, array $query = []): object
    {
        return $this->request('GET', $path, $query);
    }

    public function post(string $path, array $body = []): object
    {
        return $this->request('POST', $path, $body);
    }

    public function put(string $path, array $body = []): object
    {
        return $this->request('PUT', $path, $body);
    }

    public function delete(string $path, array $query = []): object
    {
        return $this->request('DELETE', $path, $query);
    }

    /**
     * The end user's IP address sent as x-auth-ip, or null when unknown.
     */
    public function userIp(): ?string
    {
        if ($this->userIp !== null) {
            return filter_var($this->userIp, FILTER_VALIDATE_IP) ? $this->userIp : null;
        }

        foreach (static::USER_IP_SOURCES as $source) {
            // X-Forwarded-For is "client, proxy1, proxy2": the first one is the user.
            $ip = trim(explode(',', (string) ($_SERVER[$source] ?? ''))[0]);

            // Private and reserved addresses belong to proxies or containers, not users.
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return $ip;
            }
        }

        return null;
    }

    /* ------------------------------------------------------------------
     | Internals
     * ------------------------------------------------------------------ */

    /**
     * @param  string[]  $encryptFields  fields encrypted with this request's IV (passwords)
     *
     * @throws AuthCenterException when the Auth Center cannot be reached or does not answer with JSON
     */
    protected function request(string $method, string $path, array $data = [], array $encryptFields = []): object
    {
        $method = strtoupper($method);

        // A fresh random IV for every request.
        $iv = random_bytes(openssl_cipher_iv_length(static::CIPHER));

        foreach ($encryptFields as $field) {
            if (isset($data[$field])) {
                $data[$field] = $this->encrypt((string) $data[$field], $iv);
            }
        }

        $url = $this->apiUrl.'/'.ltrim($path, '/');
        $headers = $this->buildHeaders($data, $iv);
        $options = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_CONNECTTIMEOUT => min($this->timeout, 10),
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => $this->verifySsl,
        ];

        if (in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
            $options[CURLOPT_POSTFIELDS] = json_encode($data);
            $headers[] = 'Content-Type: application/json';
        } elseif ($data) {
            $url .= '?'.http_build_query($data);
        }

        $options[CURLOPT_URL] = $url;
        $options[CURLOPT_HTTPHEADER] = $headers;

        $ch = curl_init();
        curl_setopt_array($ch, $options);
        $body = curl_exec($ch);

        if ($body === false) {
            throw new AuthCenterException('Auth Center request failed: '.curl_error($ch));
        }

        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $response = json_decode($body);

        if (! is_object($response)) {
            throw new AuthCenterException("Auth Center returned an invalid response (HTTP {$status}).", $status);
        }

        return $response;
    }

    protected function buildHeaders(array $payload, string $iv): array
    {
        $headers = [
            'Accept' => 'application/json',
            'X-Client-Id' => $this->clientId,
            'X-Client-Iv' => base64_encode($iv),
            'Signature' => $this->encrypt(json_encode($payload), $iv),
            'Authorization' => $this->token,
            static::USER_IP_HEADER => $this->userIp(),
            'User-Agent' => $_SERVER['HTTP_USER_AGENT'] ?? null,
            'X-Forwarded-For' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
        ];

        $lines = [];
        foreach (array_merge($headers, $this->additionalHeaders) as $name => $value) {
            if ($value !== null && $value !== '') {
                // No line breaks, so a value can never add another header.
                $lines[] = $name.': '.str_replace(["\r", "\n"], '', (string) $value);
            }
        }

        return $lines;
    }

    /**
     * AES-256-CBC with the client secret, as the Auth Center expects
     * (base64 of openssl's base64 output).
     */
    protected function encrypt(string $value, string $iv): string
    {
        return base64_encode((string) openssl_encrypt($value, static::CIPHER, $this->key, 0, $iv));
    }
}
