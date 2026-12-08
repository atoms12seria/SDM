# Seria Site Management

Cloudflare Workers + D1 + Durable Objects を使った、サイト制作依頼・個人チャットのスターターです。

## 現在の実装範囲

- メールアドレス＋パスワード登録（メール確認必須）
- PBKDF2-SHA-256 によるパスワードハッシュ化
- HttpOnly / Secure / SameSite=Lax セッションCookie
- 利用者ごとの依頼作成・閲覧
- 管理者の依頼一覧・ステータス変更API
- 依頼者と管理者だけがアクセスできるメッセージAPI
- Durable Objects + WebSocket によるチャット通知
- 管理者メールアドレスによる管理者ロール割り当て
- 管理者端末の登録ゲート

## 重要な注意

これは初期開発用スターターです。公開前に、ログイン・登録・メール送信・アクセス制御・WebSocketを実環境でテストしてください。追加で、ログイン試行制限、パスワード再設定、アカウント削除、監査ログ、スパム対策、バックアップ、プライバシーポリシーを実装してください。

ブラウザに保存する端末IDは複製・変更できるため、それ単独を本人確認の根拠にしてはいけません。本構成では管理者メール認証とサーバー側の承認済み端末レコードを併用します。より強い端末認証が必要な場合はWebAuthn/passkey等を追加してください。

## 1. 必要なもの

- Node.js / npm
- GitHubアカウント
- Cloudflareアカウント
- 送信ドメインを認証済みのResendアカウント（メール確認用）
- サイト用ドメイン（任意。Cloudflareで管理すると設定しやすい）

## 2. 初期設定

```bash
npm install
npx wrangler login
```

D1データベースを作成:

```bash
npx wrangler d1 create seria-site-management-db
```

表示された `database_id` を `wrangler.toml` の `REPLACE_WITH_YOUR_D1_DATABASE_ID` と置き換えます。

`wrangler.toml` の次の値を実際のURL・送信元に変更します。

- `APP_ORIGIN`: 公開するサイトのURL（末尾の `/` は不要）
- `EMAIL_FROM`: Resendで認証した送信元アドレス

## 3. 秘密情報を登録

管理者にするメールアドレスを登録します。

```bash
npx wrangler secret put ADMIN_EMAIL
npx wrangler secret put ADMIN_DEVICE_ENROLL_CODE
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put INTERNAL_SECRET
```

- `ADMIN_EMAIL`: 管理者アカウントとして使うメールアドレス（小文字）
- `ADMIN_DEVICE_ENROLL_CODE`: 管理者端末を初回登録するための長くランダムなコード
- `RESEND_API_KEY`: Resend APIキー
- `INTERNAL_SECRET`: Durable Objectへの内部通知を保護する長くランダムな秘密値

秘密値はGitHubへコミットしないでください。

## 4. D1マイグレーション

```bash
npx wrangler d1 migrations apply DB --remote
```

## 5. ローカル開発

```bash
npm run dev
```

## 6. デプロイ

```bash
npm run deploy
```

## 7. 初回管理者設定

1. `ADMIN_EMAIL` に指定したメールアドレスで一般登録します。
2. 受信メールのリンクからメールアドレスを確認します。
3. ログインします。
4. 「管理者端末の登録」に端末名と `ADMIN_DEVICE_ENROLL_CODE` を入力します。
5. 登録後、そのブラウザを管理者用端末として使用します。

管理者ロールはサーバー側で `ADMIN_EMAIL` と照合して割り当てます。ブラウザの表示切替だけで管理者にはなれません。

## 8. GitHub連携

このフォルダをGitHubリポジトリへpushし、Cloudflare Workers Buildsでリポジトリを接続するか、ローカルから `npm run deploy` してください。Workers Buildsを使う場合も、秘密情報はCloudflare側のSecretsに登録します。

## 9. メール送信

このスターターはResendのAPIを利用します。Resend側で送信ドメインのDNS認証を済ませ、APIキーをWorker Secretとして登録してください。Cloudflare Email Sendingを使う構成に切り替えることもできます。

## 10. 本番公開前の必須作業

- ログイン・登録・メール送信のレート制限
- パスワード再設定とメール変更フロー
- WebSocket再接続と重複メッセージ対策
- 管理者端末の失効・再登録画面
- 管理者による依頼ステータス変更UI
- D1バックアップとデータ保持方針
- プライバシーポリシーと利用規約
- 脆弱性・権限テスト

## 管理者ユーザー・チャット管理（追加）

`migrations/0002_admin_management.sql` を追加しています。デプロイ前にD1へマイグレーションを適用してください。

```bash
npx wrangler d1 migrations apply DB --remote
```

管理者は登録済み端末から一般ユーザー一覧を確認できます。アカウント削除は「匿名化（依頼・チャット履歴を保持）」または「完全削除（関連履歴も削除）」を選択し、管理者アカウントに登録された確認済みメールアドレスへ送信される8桁コードで確定します。コードの有効期限は5分、入力上限は5回、再送信間隔は60秒です。

管理者は依頼チャット内の個別メッセージ削除と、依頼単位のチャット全削除を実行できます。これらの操作は監査ログに記録されます。


## ルーム管理（追加）
- 管理者は依頼一覧から「ルーム削除」を実行できます。依頼レコードを削除し、外部キーの `ON DELETE CASCADE` により関連メッセージも削除します。
- 削除操作は `admin_audit_logs` に記録し、接続中のチャット参加者へ `room-deleted` を通知します。
- 一般ユーザーが同時に保持できるルームは最大3つです。上限判定と作成は単一の `INSERT ... SELECT` 文で行い、4つ目の作成をサーバー側で拒否します。
- 削除済みルームは上限数に含まれません。新規作成時に再び3つまで利用できます。
- この変更に追加のD1マイグレーションは不要です（既存の `requests` / `messages` / `admin_audit_logs` を利用）。


## 管理者メール送信（追加）

管理者画面から、確認済み一般ユーザー全員への一斉送信、1人への個別送信、チェックボックスで複数ユーザーを選択した一斉送信を行えます。送信前に対象人数と宛先を確認します。送信先はサーバー側でもD1から再検証し、未確認アドレスや一般ユーザー以外への送信を拒否します。Resend Batch APIを使い、1リクエスト最大100通ずつ送信します（全体最大1,000人）。送信結果は `admin_audit_logs` に記録します。

送信には `RESEND_API_KEY` と `EMAIL_FROM` の設定が必要です。追加のD1マイグレーションはありません。送信はサービス運営上のお知らせに限定して利用し、広告・宣伝メールには受信同意と配信停止手段を別途用意してください。


## 登録時の同意記録

新規登録では利用規約とプライバシーポリシーの両方への同意が必須です。
ブラウザ側のチェックに加え、Worker側でも `acceptTerms` と `acceptPrivacy` が
厳密に `true` であることを検証します。

同意記録は D1 の `user_consents` テーブルに保存します。
マイグレーション `0003_user_consents.sql` を適用してください。
文書のバージョンとURLは `src/index.js` の登録処理で管理しています。
文書を改定した場合は、同ファイルのバージョン値も更新してください。


## アカウント設定
- ログイン後の「アカウント設定」から表示名を変更できます（1〜40文字）。
- パスワード変更には現在のパスワードが必要です。新しいパスワードは12〜128文字です。
- パスワード変更時は全ログインセッションを無効化し、再ログインを求めます。
- この機能の追加にD1マイグレーションは不要です。


## URL短縮機能（追加）

- 管理者端末として登録済みの管理者だけが短縮URLを作成・一覧・編集・削除できます。
- 短縮IDは英大文字・英小文字・数字からなる、完全ランダムな6文字です。生成時に重複を確認し、衝突した場合は再生成します。
- 転送先はHTTP/HTTPSのみ受け付け、ユーザー情報を含むURLや不正なURLは拒否します。
- 短縮URLへのアクセスは登録先へHTTP 302で転送します。
- 作成・編集・削除は `admin_audit_logs` に記録します。
- ログイン／新規登録画面には「β版」ラベルを表示します。

### D1マイグレーション

追加した `migrations/0004_short_links.sql` を適用してください。

```bash
npx wrangler d1 migrations apply DB --remote
```

短縮URLのルートをWorkerで処理するため、`wrangler.toml` のAssets設定は `run_worker_first = true` としています。Workerで処理しない通常のファイル要求は、従来どおり `env.ASSETS.fetch(request)` に渡されます。
