# 立て替え・割り勘アプリ（共有版）セットアップ手順

Vercel（公開）＋ Supabase（データ保存）で動く、みんなで共有できる台帳アプリです。
グループを作って共有リンク＋合言葉を送れば、相手はインストール不要でブラウザから記録できます。

## アプリのファイル構成

- `public/index.html` … アプリ本体
- `public/config.js` … Supabaseの接続情報（手順3で書き換える）
- `supabase/schema.sql` … データベースの初期設定SQL（手順2で実行する）
- `vercel.json` … Vercelの設定（publicフォルダを公開）

## 手順1：Supabaseのアカウントとプロジェクト作成（約5分）

1. https://supabase.com を開き、「Start your project」からサインアップ（GitHubまたはGoogle/メールで可）
2. 「New project」でプロジェクトを作成
   - Name：なんでもOK（例：warikan）
   - Database Password：自動生成されたものをパスワード管理アプリに保存
   - Region：Northeast Asia (Tokyo) を選ぶ
3. プロジェクトの準備が終わるまで1〜2分待つ

## 手順2：データベースの初期設定（約2分）

1. Supabaseの左メニュー「SQL Editor」を開く
2. `supabase/schema.sql` の内容を全部コピーして貼り付け、「Run」を押す
3. エラーが出たら、その画面のスクリーンショットをシロに送ってください（直します）

## 手順3：接続情報をアプリに入れる（約2分）

1. Supabaseの「Project Settings（歯車）＞ API」を開く
2. 「Project URL」と「anon public」キーをコピーする
3. `public/config.js` の2か所を書き換える
   - `SUPABASE_URL`: Project URL
   - `SUPABASE_ANON_KEY`: anon public キー
   （anonキーは公開されても大丈夫な設計です。データは合言葉チェック付きの仕組み経由でしか触れません）

## 手順4：GitHubに置く（約3分）

1. GitHubで新しいリポジトリを作成（例：warikan-app、Public/Privateどちらでも可）
2. このフォルダの中身をそのままアップロード（Web画面の「uploading an existing file」でも可）

## 手順5：Vercelで公開（約3分）

1. https://vercel.com を開き、GitHubアカウントでサインアップ/ログイン
2. 「Add New > Project」で手順4のリポジトリを選んで Import
3. 設定はそのまま（vercel.json が効いて public フォルダが公開されます）で「Deploy」
4. 発行されたURL（例：https://warikan-app-xxx.vercel.app）を開いて動作確認

## 使い方

- 最初の画面でグループ名と合言葉（4文字以上）を決めて「グループを作る」
- メンバーを追加 → 立て替えを記録（均等割り・端数は自動調整）
- 「残高・精算」タブで、誰が誰にいくら払えばいいかが自動表示される
- 共有リンクをコピーしてLINEなどで送る（合言葉は別メッセージで伝えるのがおすすめ）
- 相手は合言葉を1回入れれば台帳を開ける

## 更新の反映

- 記録データ：Supabaseに保存されるので即時反映
- アプリの修正：GitHubに上げ直すと Vercel が自動で再公開（約1分）

## 費用

- Supabase / Vercel ともに無料枠で運用できます（個人利用の規模）
