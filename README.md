# ATM Banking System

Java 21 + Spring Boot 3 ile geliştirilen, JWT tabanlı kimlik doğrulamaya sahip bir bankacılık backend projesi.
Proje aşamalar halinde geliştirilmektedir; her aşama testleriyle birlikte tamamlanmadan bir sonrakine geçilmez.

## Geliştirme Aşamaları

| Aşama | Kapsam | Durum |
|-------|--------|-------|
| 1 | Proje iskeleti, PostgreSQL + Flyway, kullanıcı kaydı/girişi, JWT, roller (USER/ADMIN), global hata yönetimi, Swagger, Docker | Kod yazıldı, **testlerin çalıştırılması bekleniyor** |
| 2 | Hesap (Account) modeli, hesap açma, bakiye sorgulama (`BigDecimal`) | Planlandı |
| 3 | Para yatırma, çekme, transfer; pessimistic locking ve transaction güvenliği; işlem geçmişi | Planlandı |
| 4 | Admin uç noktaları, denetim (audit) kayıtları, giriş denemesi sınırlama | Planlandı |

## Teknolojiler

Java 21, Spring Boot 3.5, Spring Security, Spring Data JPA, PostgreSQL 16, Flyway, JJWT 0.12,
springdoc-openapi (Swagger UI), JUnit 5, Mockito, Testcontainers, Maven, Docker / Docker Compose.

## Mimari

Katmanlı yapı; bağımlılık yönü her zaman dışarıdan içeriye (controller → service → repository):

```
com.atmbank
├── controller   HTTP katmanı. Sadece doğrulama + servis çağrısı, iş kuralı yok
├── service      İş kuralları ve transaction sınırı (arayüz + implementasyon)
├── repository   Spring Data JPA arayüzleri
├── entity       JPA varlıkları (User, Role)
├── dto          İstek/yanıt record'ları; entity API'ye asla doğrudan çıkmaz
├── security     JWT üretimi/doğrulaması, filtre, UserDetails
├── config       SecurityConfig, OpenApiConfig, AdminSeeder
└── exception    ApiError, özel exception'lar, GlobalExceptionHandler
```

## Güvenlik Kararları

- Parolalar **BCrypt** ile hashlenir; hash hiçbir yanıtta dönmez, DTO `toString()` parolayı maskeler.
- JWT: HMAC-SHA256, `issuer` doğrulaması, kısa ömür (varsayılan 15 dk). Anahtar en az 256 bit değilse uygulama **başlamaz**.
- Her istekte kullanıcı veritabanından yüklenir; silinen/pasif kullanıcının token'ı geçersiz olur.
- Genel kayıt her zaman `USER` rolü üretir; rol istemciden **asla** alınmaz (mass-assignment koruması).
- Giriş hatası kullanıcı var/yok bilgisini sızdırmaz ("Invalid username or password").
- Oturum yok (stateless), bu yüzden CSRF kapalıdır. Hata yanıtları iç ayrıntı/stack trace içermez.
- Tüm gizli bilgiler ortam değişkenlerinden okunur; kodda veya repoda parola yoktur (`.env` git'e girmez).
- Eşzamanlı kayıt yarışı: kullanıcı adı/e-posta için veritabanı `UNIQUE` kısıtı son söz sahibidir ve `409` döner.

## Kurulum

Gereksinimler: JDK 21, Maven 3.9+, Docker.

### 1. Ortam değişkenlerini hazırlayın

```bash
cp .env.example .env
# JWT sırrı üretin ve .env içindeki JWT_SECRET alanına yapıştırın:
openssl rand -base64 48
```

`.env` içinde en az şunları doldurun: `DB_PASSWORD`, `JWT_SECRET`.
İlk admini oluşturmak için `ADMIN_USERNAME`, `ADMIN_EMAIL`, `ADMIN_PASSWORD` (en az 12 karakter) değerlerini de girin.

| Değişken | Zorunlu | Açıklama |
|----------|---------|----------|
| `DB_PASSWORD` | evet | PostgreSQL parolası |
| `DB_USERNAME`, `DB_NAME` | hayır | Varsayılan `atmbank` |
| `DB_URL` | hayır | Yerelde çalıştırırken varsayılan `jdbc:postgresql://localhost:5432/atmbank` |
| `JWT_SECRET` | evet | Base64, çözülünce en az 32 bayt |
| `JWT_EXPIRATION_MINUTES` | hayır | Varsayılan 15 |
| `ADMIN_USERNAME` / `ADMIN_EMAIL` / `ADMIN_PASSWORD` | hayır | Üçü de doluysa ilk açılışta ADMIN oluşturulur |
| `SWAGGER_ENABLED` | hayır | Üretimde `false` yapın |

### 2a. Her şeyi Docker ile çalıştırma

```bash
docker compose up --build
```

### 2b. Uygulamayı yerelde, sadece veritabanını Docker'da çalıştırma

```bash
docker compose up -d postgres
set -a; source .env; set +a
mvn spring-boot:run
```

Uygulama: http://localhost:8080 — Swagger UI: http://localhost:8080/swagger-ui.html — Sağlık: `/actuator/health`

## API (Aşama 1)

| Metot | Yol | Yetki | Açıklama |
|-------|-----|-------|----------|
| POST | `/api/v1/auth/register` | Herkese açık | USER hesabı oluşturur |
| POST | `/api/v1/auth/login` | Herkese açık | JWT döner |
| GET | `/api/v1/users/me` | Giriş yapmış | Kendi profilini döner |
| * | `/api/v1/admin/**` | ADMIN | Aşama 4'te doldurulacak; şimdiden korumalı |

```bash
curl -X POST localhost:8080/api/v1/auth/register -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"alice@example.com","password":"S3curePass123","fullName":"Alice Doe"}'

TOKEN=$(curl -s -X POST localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"S3curePass123"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["accessToken"])')

curl localhost:8080/api/v1/users/me -H "Authorization: Bearer $TOKEN"
```

Tüm hatalar aynı biçimde döner:

```json
{ "timestamp": "...", "status": 400, "error": "Bad Request", "message": "Validation failed",
  "path": "/api/v1/auth/register", "violations": [ { "field": "password", "message": "..." } ] }
```

## Testler

```bash
mvn test      # Birim ve controller testleri (Docker gerekmez)
mvn verify    # Yukarıdakiler + gerçek PostgreSQL ile entegrasyon testi AuthFlowIT (Docker gerekir)
```

| Test sınıfı | Ne doğrular |
|-------------|-------------|
| `JwtServiceTest` | Üretim, süre dolumu, yanlış imza/issuer, `alg=none`, kısa/geçersiz sır |
| `JwtAuthenticationFilterTest` | Geçerli/geçersiz/eksik token, silinmiş kullanıcı |
| `AuthServiceImplTest` | Kayıt normalizasyonu, BCrypt, çakışmalar, DB yarışı, giriş |
| `UserServiceImplTest` | Profil dönüşü, bulunamayan kullanıcı |
| `AdminSeederTest` | Admin oluşturma, atlama, zayıf parola reddi |
| `AuthControllerTest` | HTTP durum kodları, doğrulama, mass-assignment, hata gövdesi |
| `UserControllerTest` | 401/403/404, rol kontrolü |
| `AuthFlowIT` | Flyway + JPA şema doğrulaması + kayıt→giriş→`/me`, admin seed, sahte token |
