# Довідник API

<a href="api.md">English</a> · <b>Українська</b>

## Домовленості

- Базовий шлях: `/api`. Запити й відповіді у форматі JSON, якщо не зазначено інше.
- Автентифікація: `Authorization: Bearer <token>`. Адреси, позначені як **публічні**, її не потребують.
- Ліміти рахуються для адреси клієнта за хвилину. Якщо ліміт не вказано, він становить 600.
- Ідентифікатори — UUID. Час — ISO 8601 в UTC з мілісекундами, наприклад `2026-11-29T10:02:03.456Z`.
- Зашифровані значення — непрозорі рядки, які створює клієнт: `v1.<iv>.<шифротекст>` для симетричного шифрування й `s1.<…>` для ключів, запечатаних публічним ключем. Сервер перевіряє лише їхній формат.
- Помилки: `{"error":"code"}` із відповідним HTTP-статусом.

### Типові помилки

| Статус | Код | Значення |
|---|---|---|
| 400 | `invalid_request` | Тіло, параметри чи шлях не пройшли перевірку. |
| 401 | `unauthorized` | Токена немає, він недійсний, прострочений чи відкликаний. |
| 403 | `forbidden` | Користувача впізнано, але бракує права. |
| 403 | `twofa_required` | Команда вимагає двофакторну автентифікацію. |
| 403 | `membership_pending` | Членство ще не активне. |
| 403 | `no_project_access` | Користувач не може відкрити папку або не має її ключа. |
| 404 | `not_found` | Об’єкт не існує або належить іншій команді. |
| 409 | `change_pending` | Для запису вже є зміна, що чекає підтвердження. |
| 413 | `payload_too_large` | Тіло перевищує ліміт маршруту. |
| 429 | `rate_limited` | Забагато запитів із цієї адреси. |
| 500 | `internal_error` | Неочікувана помилка, подробиці в лозі сервера. |

## Стан і події

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/health` | публічна | Повертає `{"ok":true}`. |
| GET | `/events` | користувач · 60/хв | Server-sent events: `orgs`, `org` (з `orgId`), `sessions`, `favorites`. |

## Автентифікація

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| POST | `/auth/prelogin` | публічна · 30/хв | `{email}` → `{salt, kdf}`. Для невідомої пошти повертається стабільна фіктивна сіль, тож відповідь не розкриває, чи існує акаунт. |
| POST | `/auth/register` | публічна · 10/хв | Створює акаунт і першу команду. Тіло: `userId, email, salt, kdf, authHash, protectedKey, publicKey, protectedPrivateKey, org{id, name, orgKey}, locale?`. Повертає `201`. `409 email_taken`. |
| POST | `/auth/login` | публічна · 10/хв | `{email, authHash, totp?}` → `{token, userId, protectedKey, publicKey, protectedPrivateKey, locale}`. `totp` приймає шестизначний код або резервний код. `401 invalid_credentials`, `totp_required`, `invalid_totp`. |
| POST | `/auth/logout` | користувач | Відкликає поточний сеанс. |
| POST | `/auth/password` | користувач · 10/хв | `{authHash, newAuthHash, salt, kdf, protectedKey}`. Відкликає всі інші сеанси й пристрої швидкого розблокування. `401 invalid_password`. |
| POST | `/auth/recover/start` | публічна · 5/хв | `{email, recoveryAuth}` → `{recoveryKey}`. `401 invalid_recovery`. |
| POST | `/auth/recover/complete` | публічна · 5/хв | Задає новий майстер-пароль за ключем відновлення й замінює ключ: `{email, recoveryAuth, salt, kdf, authHash, protectedKey, newRecoveryAuth, newRecoveryKey}`. Відкликає всі сеанси й пристрої. |

## Акаунт

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/me` | користувач | `{userId, email, twoFactorEnabled, locale, avatarVersion, totpPolicy, recoveryCreatedAt, backupCodesLeft}`. |
| PUT | `/me/locale` | користувач | `{locale: "uk" \| "en"}`. |
| PUT | `/me/totp-policy` | користувач | `{policy: "always" \| "new_ip"}`. |
| PUT | `/me/recovery` | користувач · 10/хв | `{authHash, recoveryAuth, recoveryKey}`. Створює або замінює ключ відновлення. |
| PUT | `/me/avatar` | користувач · 20/хв · 512 КБ | `{image}` у base64: PNG, JPEG чи WebP до 256 КБ → `{avatarVersion}`. |
| DELETE | `/me/avatar` | користувач | Видаляє аватар. |
| GET | `/avatars/{userId}` | користувач | Аватар власний або людини зі спільної команди. |

## Двофакторна автентифікація

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| POST | `/2fa/setup` | користувач · 10/хв | `{otpauth, secret, qr}`, де `qr` — PNG у вигляді data URL. `409 totp_already_enabled`. |
| POST | `/2fa/enable` | користувач · 10/хв | `{code}` → `{ok, backupCodes}` з десятьма одноразовими кодами. |
| POST | `/2fa/disable` | користувач · 10/хв | `{authHash, code}`. `409 twofa_enforced`, якщо команда її вимагає. |
| POST | `/2fa/backup-codes` | користувач · 10/хв | `{authHash}` → `{codes}`. Замінює всі резервні коди. |

## Сеанси й швидке розблокування

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/sessions` | користувач | Активні сеанси: `id, kind, ip, userAgent, createdAt, lastSeenAt, current`. |
| DELETE | `/sessions/{id}` | користувач | Завершує інший сеанс і його пристрої швидкого розблокування. `400 current_session`. |
| POST | `/sessions/revoke-others` | користувач | `{keepDevice?}` → `{ok, count}`. |
| POST | `/unlock-devices` | користувач · 20/хв | `{method: "none" \| "pin" \| "totp", pin?}` → `{id, secret}`. |
| DELETE | `/unlock-devices/{id}` | користувач | Видаляє пристрій. |
| POST | `/unlock-devices/{id}/unlock` | публічна · 15/хв | `{pin?, code?, secret?}` → новий сеанс і зашифровані ключі акаунта. Після трьох невдач пристрій відкликається: `401 unlock_revoked`. |

## Команди

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs` | користувач | Команди користувача з роллю, правами, запечатаним ключем команди, налаштуваннями й `pendingApprovals`. |
| POST | `/orgs` | користувач | `{id, name, orgKey}`. Створює команду з типовими ролями. |
| PATCH | `/orgs/{orgId}` | `team.settings` | Будь-що з `name, require2fa, requireApproval, description, website, contactEmail`. |
| PUT | `/orgs/{orgId}/avatar` | `team.settings` · 20/хв | Логотип команди, правила як для аватара. |
| DELETE | `/orgs/{orgId}/avatar` | `team.settings` | Видаляє логотип. |
| GET | `/orgs/{orgId}/avatar` | учасник | Логотип команди. |

## Учасники й ролі

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs/{orgId}/members` | учасник | Усі учасники, зокрема в очікуванні й видалені. |
| POST | `/orgs/{orgId}/lookup` | `members.add` · 30/хв | `{email}` → `{registered: false}` або `{registered, userId, email, publicKey}`. `409 already_member`. |
| POST | `/orgs/{orgId}/members` | `members.add` | `{userId, roleId, orgKey}` додає зареєстрованого користувача. |
| POST | `/orgs/{orgId}/members/{userId}/activate` | `members.add` | `{orgKey}` активує учасника в очікуванні. |
| PATCH | `/orgs/{orgId}/members/{userId}` | `members.assign` | `{roleId?, owner?}`. Змінювати власника може лише власник. `409 last_owner`. |
| POST | `/orgs/{orgId}/members/{userId}/remove` | `members.remove` | Видаляє учасника, його ключі папок, позначає всі записи, які він міг бачити, для заміни й повертає звіт. |
| GET | `/orgs/{orgId}/offboarding/{userId}` | `members.remove` | Звіт після видалення: записи з `lastViewedAt`, `rotated`, `checked`. |
| GET | `/orgs/{orgId}/key-tasks` | учасник | Учасники, що чекають активації, і ключі папок, які викликач має запечатати для інших. |
| GET | `/orgs/{orgId}/roles` | учасник | Ролі з правами й кількістю учасників. |
| POST | `/orgs/{orgId}/roles` | `roles.manage` | `{name, perms}` → `201 {id}`. |
| PUT | `/orgs/{orgId}/roles/{roleId}` | `roles.manage` | `{name?, perms?}`. |
| DELETE | `/orgs/{orgId}/roles/{roleId}` | `roles.manage` | `409 role_in_use`, `last_role`. |
| GET | `/orgs/{orgId}/invites` | `members.add` | Старі запрошення за поштою, що ще чекають. |
| POST | `/orgs/{orgId}/invites` | користувач | Завжди `410 invites_disabled`: учасників додають через пошук за поштою. |
| DELETE | `/invites/{id}` | `members.add` | Скасовує запрошення. |
| POST | `/invites/{id}/info` | публічна · 20/хв | `{token}` → дані запрошення. |
| POST | `/invites/{id}/accept` | користувач · 20/хв | `{token}` → `{orgId}`. |

## Керування доступом

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs/{orgId}/grants?targetKind=&targetId=` | перегляд цілі, `roles.manage` для команди | Доступи до цілі й успадковані, кожен із полем `inherited`. |
| PUT | `/orgs/{orgId}/grants` | керування ціллю, `roles.manage` для команди | `{targetKind, targetId, subjectKind: "user" \| "role", subjectId, perms, expiresAt?}`. Порожній `perms` прибирає доступ. |
| PUT | `/orgs/{orgId}/restricted` | керування ціллю | `{targetKind: "client" \| "project", targetId, restricted}` перемикає «лише для вибраних». |

## Сховище

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs/{orgId}/tree` | учасник | Видимі групи й папки із зашифрованими назвами, правами й запечатаним ключем папки для викликача. |
| POST | `/orgs/{orgId}/clients` | `folders.create` | `{id, data}` створює групу. |
| PUT | `/clients/{id}` | керування | `{data}` перейменовує групу. |
| DELETE | `/clients/{id}` | керування | `{label?}` видаляє групу; її папки залишаються. |
| POST | `/orgs/{orgId}/projects` | `folders.create` або керування групою | `{id, clientId?, data, keys}`; `keys` містить рівно запечатаний ключ автора. |
| PUT | `/projects/{id}` | керування | `{data, clientId?}` перейменовує чи переносить папку. |
| POST | `/projects/{id}/keys` | перегляд | `{grants: [{userId, wrappedKey}]}` додає запечатані ключі учасникам, що мають доступ. |
| GET | `/projects/{id}/items` | перегляд | Записи із зашифрованими метаданими, позначкою заміни й змінами в очікуванні (`pending`). |
| POST | `/projects/{id}/items` | створення | `{id, meta, secret}` → `201`, або `202 {pending}`, коли ввімкнено підтвердження змін. |
| POST | `/projects/{id}/items/bulk` | створення | `{items, source?}`, до 500 записів. |
| GET | `/items/{id}/secret?action=&field=` | перегляд | `{secret}`. Записується як перегляд. |
| POST | `/items/{id}/events` | перегляд · 120/хв | `{action: "copy" \| "open", field}` для журналу. |
| PUT | `/items/{id}` | редагування | `{meta, secret, rotated}`. |
| PUT | `/items/{id}/move` | видалення в джерелі, створення в цілі | `{projectId, meta, secret}`, перешифровані для цільової папки. |
| POST | `/items/{id}/rotation-ok` | редагування | Знімає попередження про заміну без зміни пароля. |
| PUT | `/items/{id}/favorite` | перегляд | `{on}`. Обране в кожного своє. |
| GET | `/orgs/{orgId}/favorites` | учасник | ID обраних записів викликача. |
| POST | `/orgs/{orgId}/vault-dump` | учасник · 10/хв | `{purpose: "export" \| "audit"}` → усі записи, які викликач може переглядати, із зашифрованими секретами. Записується в журнал. |
| POST | `/orgs/{orgId}/offline` | учасник · 120/хв | `{since?}` → усі записи, які викликач може переглядати, для копії в застосунку для комп’ютера. `meta` і `secret` є лише в записах, змінених від `since`. Записується в журнал раз на добу. |
| POST | `/orgs/{orgId}/offline/events` | учасник · 60/хв | `{events: [{itemId, type, action?, field?, at}]}`, до 500. Додає в журнал перегляди без інтернету. |
| GET | `/breach/{prefix}` | користувач | Діапазон Have I Been Pwned для п’ятисимвольного префікса SHA-1, звичайним текстом. `502 breach_unavailable`. |
| GET | `/icon/{domain}` | користувач | Кешована іконка сайту. `404 icon_not_found`. |

## Кошик

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| DELETE | `/items/{id}` | видалення | `{label?}` переміщує запис у кошик. |
| POST | `/items/{id}/restore` | видалення | Відновлює запис. |
| DELETE | `/items/{id}/purge` | видалення | Видаляє запис назавжди. |
| DELETE | `/projects/{id}` | керування | Переміщує папку в кошик. |
| POST | `/projects/{id}/restore` | керування | Відновлює папку. |
| DELETE | `/projects/{id}/purge` | керування | Видаляє папку назавжди. |
| GET | `/orgs/{orgId}/trash` | учасник | `{retentionDays, folders, items}`, які викликач може відновити. |

## Підтвердження змін

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs/{orgId}/changes` | учасник | `{canApprove, changes}`: ті, хто підтверджує, бачать усі зміни в очікуванні й нещодавні в папках, які можуть переглядати; решта — лише свої. |
| POST | `/changes/{id}/approve` | `changes.approve` | Застосовує зміну. `409 change_decided`, `change_stale`. |
| POST | `/changes/{id}/reject` | `changes.approve` | `{comment?}`. |
| DELETE | `/changes/{id}` | автор | Скасовує власну зміну в очікуванні. |

## Запити доступів

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| POST | `/projects/{id}/requests` | створення | `{id, message, templates, publicKey, protectedPrivateKey, expiresInHours}` → `201 {token, expiresAt}`. |
| GET | `/projects/{id}/requests` | створення | Запити папки з їхніми запечатаними відповідями. |
| POST | `/requests/{id}/close` | створення | `{status: "imported" \| "cancelled"}`. |
| POST | `/requests/{id}/open` | публічна · 30/хв | `{token}` → `{orgName, message, templates, publicKey, expiresAt}`. |
| POST | `/requests/{id}/submit` | публічна · 10/хв · 6 МБ | `{token, submission}`, де відповідь запечатано публічним ключем запиту. |

## Журнал дій

| Метод | Шлях | Доступ | Опис |
|---|---|---|---|
| GET | `/orgs/{orgId}/log` | `log.view` | Параметри: `limit` (1–500, за замовчуванням 100), `before` (ID запису), `userId`, `itemId`, `projectId`, `actions` (через кому, з шаблонами на кшталт `item.*`), `from`, `to`. |
