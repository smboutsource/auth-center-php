# Auth Center PHP

Library PHP untuk login ke SMB Auth Center.

Aplikasi hanya melakukan **login**. Fitur pengelolaan akun hanya bisa dilakukan di Auth Center (aplikasi id 1) dan ditolak API (`403`) bila dipanggil dari aplikasi lain:

- daftar akun (register)
- ganti password
- hapus akun dan semua pengelolaan user, role, aplikasi, menu, log, dan blokir login (`/user`, `/role`, `/application`, `/menu`, `/log`, `/login-block`)
- aktivasi dan reset 2FA

## Instalasi

```bash
composer require hokibgs/auth-center:^2.0
```

Butuh PHP 7.4+ dengan ekstensi `curl`, `json`, dan `openssl`.

## Cara Penggunaan

### 🔧 Inisialisasi Client

```php
use Hokibgs\AuthCenter\AuthCenter;

$auth = new AuthCenter(
    apiUrl: 'https://auth-center.example.com',
    clientId: 'your-client-id',          // nama aplikasi di Auth Center (X-Client-Id)
    clientSecret: 'your-client-secret',  // access token aplikasi
);
```

Argumen keempat (opsional) adalah timeout dalam detik, default `30`.

Setiap response adalah JSON dari API dalam bentuk object: `code`, `success`, `message`, `data` (dan `errors` untuk error validasi). Selalu cek `$response->success`.

### 🌐 IP User (`x-auth-ip`)

Setiap request mengirim header **`x-auth-ip` berisi IP address user (pengunjung aplikasi Anda), bukan IP server aplikasi**. Auth Center memakai IP ini untuk:

- membatasi percobaan login yang salah per IP (blokir brute force),
- mencatat IP user di log aktivitas dan daftar blokir login.

Bila header ini kosong atau berisi IP server aplikasi, pembatasan per IP tidak berjalan (hanya batas per akun yang tetap berlaku) dan log tidak menunjukkan IP user yang sebenarnya.

Secara default library mengambil IP user dari (berurutan, IP publik pertama yang valid): `CF-Connecting-IP`, `X-Forwarded-For` (alamat pertama), `X-Real-IP`, lalu `REMOTE_ADDR`. IP private/reserved (proxy, container) dilewati. Bila framework Anda sudah tahu IP user yang benar, set sendiri:

```php
// Laravel (dengan TrustProxies sudah dikonfigurasi)
$auth->setUserIp($request->ip());
```

Header lain yang dikirim otomatis: `X-Client-Id`, `X-Client-Iv`, `Signature`, `Authorization` (bila token di-set), `User-Agent` dan `X-Forwarded-For` (diteruskan dari request user).

### 🔐 Login

```php
$response = $auth->login($email, $password);

if (! $response->success) {
    // password salah, akun diblokir, 2FA belum aktif, dll.
    // Detail per field (bila ada) di $response->errors
    return showError($response->message);
}

$_SESSION['auth_token'] = $response->data->token;
```

2FA wajib untuk semua user dan hanya diaktifkan di Auth Center. User yang belum mengaktifkan 2FA ditolak login (`403`) dengan pesan untuk mengaktifkan 2FA melalui Auth Center terlebih dahulu: tampilkan `$response->message` ke user.

Library ini tidak menangani kode 2FA, jadi aplikasi yang memakainya tidak boleh dimasukkan ke `TWO_FACTOR_CLIENT_IDS` di API (daftar aplikasi yang meminta kode 2FA saat login).

### 🧩 Captcha

Bila Auth Center mewajibkan captcha untuk aplikasi Anda (`CAPTCHA_CLIENT_IDS` di API), ambil captcha lalu kirim jawabannya saat login:

```php
$captcha = $auth->get('/auth/captcha');
// $captcha->data->required, ->token, ->image (data URI PNG), ->expiresIn

$response = $auth->login($email, $password, [
    'captcha_token' => $captcha->data->token,
    'captcha' => $jawabanUser,
]);
```

### 👤 Ambil Profile

```php
$auth->setToken($_SESSION['auth_token']);
$profile = $auth->getProfile('email@example.com');
// role & permission user di aplikasi ini
```

### 📡 Request Lain

Endpoint yang boleh dipakai aplikasi selain Auth Center:

| Method | Endpoint | Keterangan |
| --- | --- | --- |
| `POST` | `/auth/login` | pakai `login()` |
| `GET` | `/auth/captcha` | captcha login |
| `GET` | `/account/profile` | pakai `getProfile()` |
| `GET` | `/profile` | profile user dari token |
| `PUT` | `/profile` | ubah nama / foto user |
| `GET` | `/ip` | daftar IP whitelist aplikasi |
| `GET` | `/role/permissions` | daftar role & permission aplikasi |

```php
$auth->setToken($_SESSION['auth_token']);

$response = $auth->get('/profile');
$response = $auth->put('/profile', ['fullname' => 'Nama Baru']);
$roles = $auth->get('/role/permissions');
```

`get()`, `post()`, `put()`, dan `delete()` tetap tersedia untuk request lain.

### 📤 Menambahkan Custom Headers

```php
$auth->setHeaders([
    'X-My-App' => 'CustomHeaderValue',
]);
```

### ⚠️ Error Koneksi

Error dari API (password salah, `403`, dll.) dikembalikan sebagai response dengan `success = false`. Exception `Hokibgs\AuthCenter\AuthCenterException` hanya dilempar bila Auth Center tidak bisa dihubungi atau tidak menjawab dengan JSON.

```php
use Hokibgs\AuthCenter\AuthCenterException;

try {
    $response = $auth->login($email, $password);
} catch (AuthCenterException $e) {
    // Auth Center tidak bisa dihubungi
}
```

Verifikasi sertifikat SSL mati secara default (sama seperti v1). Bisa dinyalakan dengan `$auth->setVerifySsl(true)`.

## Upgrade dari v1

- Register, ganti password, dan hapus akun dihapus dari library. Arahkan user ke Auth Center untuk itu. Begitu juga `/user` dan endpoint admin lainnya: hanya untuk Auth Center.
- `post()` / `put()` tidak lagi mengenkripsi field `password`, `password_confirmation`, dan `old_password`. Password hanya dikirim lewat `login()`.
- Response yang bukan JSON dan error koneksi melempar `AuthCenterException` (sebelumnya `null` / `Exception`).
