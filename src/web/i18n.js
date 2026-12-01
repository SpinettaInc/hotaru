// Interface text in other languages. English is the key. Only the interface
// is translated: findings and their fix steps come from the checks and stay in
// English for now.

const JA = {
    'Fail': '不合格', 'Warning': '警告', 'Pass': '合格', 'Info': '情報', 'Not checked': '未実施', 'Error': 'エラー',
    'critical': '重大', 'high': '高', 'medium': '中', 'low': '低',
    '{n} critical': '重大 {n}', '{n} high': '高 {n}', '{n} medium': '中 {n}', '{n} low': '低 {n}',
    'Grade {grade}': '評価 {grade}',
    'partial: {n}% of checks': '一部のみ（全項目の{n}%）',
    '{counted} checks counted, {coverage}% of the full list. {requests} requests in {seconds} s, all from this browser.': '{counted}項目を採点（全体の{coverage}%）。このブラウザから{requests}件のリクエストを{seconds}秒で実行しました。',
    'The scan was cancelled, so this report is partial.': '診断を途中で止めたため、このレポートは一部のみです。',
    'This is the outside view: DNS, email, certificates and public services. A browser cannot read another site\'s headers, scripts or cookies. ': '外から見える範囲（DNS、メール、証明書、公開サービス）の診断です。ブラウザからは別サイトのヘッダー、スクリプト、Cookieを読み取れません。',
    'Scan from inside the site': 'サイト内から診断する',
    '{link} to check the rest.': '残りの項目を確認するには「{link}」をご覧ください。',
    'This report was opened from a link. It was not produced by a scan in this browser, and the link could have been edited.': 'このレポートは共有リンクから開かれたものです。このブラウザで診断した結果ではなく、内容が書き換えられている可能性があります。',
    'Sample report from a test site built to fail. It is not a scan of your site.': '意図的に問題を含めたテストサイトのサンプルレポートです。あなたのサイトの診断結果ではありません。',
    'Download PDF report': 'PDFレポートをダウンロード', 'Copy fix prompt for an AI assistant': 'AIアシスタント用の修正プロンプトをコピー', 'New scan': '新しい診断',
    'JSON': 'JSON', 'CSV': 'CSV', 'SARIF': 'SARIF', 'Print': '印刷', 'Copy share link': '共有リンクをコピー', 'Compare with an earlier report': '以前のレポートと比較',
    'Copied': 'コピーしました', 'Copy was blocked by the browser': 'ブラウザによりコピーがブロックされました',
    'The link holds the whole report, including host names and paths. Send it only to people who may see them.': 'リンクにはホスト名やパスを含むレポート全体が入っています。見せてよい相手にだけ送ってください。',
    'That file is not a Hotaru JSON report.': 'このファイルはHotaruのJSONレポートではありません。',
    'What to fix first': '優先して修正する項目', 'Nothing needs fixing in the checks that ran.': '実施した項目に修正が必要な問題はありません。',
    'Score by area': '分野別スコア', 'All findings': 'すべての結果', 'What to do': '対応方法', 'n/a': '対象外',
    '{n} not run': '{n}項目未実施', 'and {n} more in the JSON export': 'ほか{n}件（JSON出力に含まれます）',
    'Changes since {date}': '{date}からの変化', 'Score {before} to {after} ({delta})': 'スコア {before} → {after}（{delta}）',
    'The earlier report is for a different site ({host}).': '以前のレポートは別のサイト（{host}）のものです。',
    'One report is an outside view and the other an inside view, so only the checks that ran in both are compared.': '一方は外からの診断、もう一方はサイト内からの診断です。両方で実施した項目だけを比較しています。',
    'Fixed ({n})': '解決済み（{n}）', 'New ({n})': '新たな問題（{n}）', 'Still open: {n}. Compared {compared} checks.': '未解決 {n}件（{compared}項目を比較）',
    'Scripts: {added} added, {changed} changed, {removed} removed.': 'スクリプト：追加{added}件、変更{changed}件、削除{removed}件。',
    'Domain or URL to scan': '診断するドメインまたはURL', 'Scan': '診断', 'Scan this page': 'このページを診断', 'How thorough': '診断レベル',
    'Quick': 'クイック', 'Standard': '標準', 'Deep': '詳細',
    'DNS, email and everything readable from the page. No file probes and no public-service lookups. About 10 seconds.': 'DNS、メール、ページから読み取れる項目を診断。公開ファイルの探索と外部サービスへの照会は行いません（約10秒）。',
    'Adds certificate history, vulnerable-library lookup, file probes and a 20-page crawl. One to three minutes.': '証明書の履歴、脆弱なライブラリの照合、公開ファイルの探索、20ページのクロールを追加（1〜3分）。',
    'Adds a 200-page crawl, up to 400 subdomains and a 60-second runtime watch. Can take 15 minutes or more.': '200ページのクロール、最大400サブドメインの調査、60秒間の実行時監視を追加（15分以上かかる場合があります）。',
    'I own this site or have permission to test it. ': 'このサイトの所有者であるか、診断の許可を得ています。',
    'On the site, lets Hotaru request a fixed list of well-known file paths (/.git/HEAD, /.env, backups). From outside, it sends one request with your cookies for that site, to test CORS. Without this it only reads what any visitor is sent.': 'サイト上で実行すると、代表的な機密パス（/.git/HEAD、/.env、バックアップなど）が公開されていないかを確認します。外からの診断では、CORSを調べるためにそのサイトのCookieを付けたリクエストを1件送ります。チェックを入れない場合は、通常の閲覧で届く範囲だけを確認します。',
    'Allow lookups at public services. ': '外部の公開サービスへの照会を許可します。',
    'Your browser sends the domain name to {services}. DNS questions always go to Cloudflare or Google DNS over HTTPS.': 'ドメイン名を{services}に送信します。DNSの問い合わせは、常にHTTPS経由でCloudflareまたはGoogleへ送られます。',
    'Reading the page': 'ページを読み込んでいます', 'Reading the page response': 'ページの応答を読み込んでいます', 'Reading scripts: {done} of {total}': 'スクリプトを読み込み中：{total}件中{done}件',
    'Hotaru security scanner': 'Hotaru セキュリティ診断',
    'Starting': '開始しています', 'Scanning {target}': '{target}を診断中', 'Stop and show what was found': '中止してここまでの結果を表示', 'Stopping': '停止中',
    'The scan runs in this tab. Keep it open. Long scans carry on while you read other tabs, a little slower.': '診断はこのタブで実行されるため、開いたままにしてください。別のタブを見ていても、少し遅くなりますが診断は続きます。',
    '{done} of {total} checks done': '{total}項目中{done}項目完了', 'The scan could not run: ': '診断を実行できませんでした：',
    'HTTPS and certificates': 'HTTPSと証明書', 'Security headers': 'セキュリティヘッダー', 'Scripts and supply chain': 'スクリプトとサプライチェーン',
    'Page content, cookies and storage': 'ページの内容、Cookie、ストレージ', 'Exposed files and disclosure': '公開ファイルと情報露出',
    'Email authentication': 'メール認証', 'DNS': 'DNS', 'Runtime behaviour': '実行時の挙動',
    'No score': 'スコアなし', 'Score {n} out of 100': '100点中{n}点',
    'Capped at 39 because of a critical finding.': '重大な問題があるため、スコアの上限は39です。', 'Capped at 69 because of a high-severity finding.': '重要度「高」の問題があるため、スコアの上限は69です。',
    'Enter a domain or a URL.': 'ドメインまたはURLを入力してください。', 'That does not look like a domain or a URL.': 'ドメインまたはURLの形式ではありません。', 'Only http and https sites can be scanned.': '診断できるのはhttpとhttpsのサイトだけです。', 'That host name is not valid.': 'ホスト名が正しくありません。',
    'This share link is damaged or cut short, so the report could not be opened.': '共有リンクが壊れているか途中で切れているため、レポートを開けませんでした。',
    'This report is too large for a link. Send the JSON or PDF file.': 'このレポートはリンクにするには大きすぎます。JSONかPDFのファイルを送ってください。',
    'Close': '閉じる', 'Findings and fix steps are in English.': '診断結果と対応方法は英語で表示されます。'
};

const LANGUAGES = { ja: JA };

/* Returns a function that translates an English interface string and fills in {placeholders}. */
export function translator(lang) {
    const table = LANGUAGES[String(lang || '').toLowerCase().split('-')[0]] || null;
    const tr = (text, values) => {
        const out = table && Object.hasOwn(table, text) ? table[text] : text;
        return values ? out.replace(/\{(\w+)\}/g, (m, key) => (values[key] === undefined ? m : values[key])) : out;
    };
    tr.translated = Boolean(table);
    return tr;
}
