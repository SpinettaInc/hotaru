// Interface text in other languages. English is the key. Only the interface
// is translated: findings and their fix steps come from the checks and stay in
// English for now.

const JA = {
    'Fail': '不合格', 'Warning': '注意', 'Pass': '合格', 'Info': '情報', 'Not checked': '未実施', 'Error': 'エラー',
    'critical': '緊急', 'high': '高', 'medium': '中', 'low': '低',
    'Grade {grade}': '評価 {grade}',
    'partial: {n}% of checks': '一部のみ：全項目の{n}%',
    '{counted} checks counted, {coverage}% of the full list. {requests} requests in {seconds} s, all from this browser.': '{counted}項目を採点（全項目の{coverage}%）。リクエスト{requests}件、{seconds}秒。すべてこのブラウザから送信しました。',
    'The scan was cancelled, so this report is partial.': '診断を途中で止めたため、このレポートは一部のみです。',
    'This is the outside view: DNS, email, certificates and public services. A browser cannot read another site\'s headers, scripts or cookies. ': '外から見える範囲（DNS、メール、証明書、公開サービス）の診断です。ブラウザは別のサイトのヘッダー、スクリプト、Cookieを読めません。',
    'Scan from inside the site': 'サイトの中から診断する',
    ' to check the rest.': 'と、残りの項目も確認できます。',
    'This report was opened from a link. It was not produced by a scan in this browser, and the link could have been edited.': 'このレポートはリンクから開いたものです。このブラウザで診断した結果ではなく、リンクが書き換えられている可能性もあります。',
    'Sample report from a test site built to fail. It is not a scan of your site.': '問題を含むように作ったテストサイトのサンプルレポートです。あなたのサイトの診断結果ではありません。',
    'Download PDF report': 'PDFレポートをダウンロード', 'Copy fix prompt for an AI assistant': 'AIアシスタント用の修正プロンプトをコピー', 'New scan': '新しい診断',
    'JSON': 'JSON', 'CSV': 'CSV', 'SARIF': 'SARIF', 'Print': '印刷', 'Copy share link': '共有リンクをコピー', 'Compare with an earlier report': '以前のレポートと比較',
    'Copied': 'コピーしました', 'Copy was blocked by the browser': 'ブラウザがコピーを許可しませんでした',
    'The link holds the whole report, including host names and paths. Send it only to people who may see them.': 'リンクにはホスト名やパスを含むレポート全体が入っています。見せてよい相手にだけ送ってください。',
    'That file is not a Hotaru JSON report.': 'このファイルはHotaruのJSONレポートではありません。',
    'What to fix first': '優先して直す項目', 'Nothing needs fixing in the checks that ran.': '実施した項目に、修正が必要なものはありません。',
    'Score by area': '分野別スコア', 'All findings': 'すべての結果', 'What to do': '対応方法', 'n/a': '対象外',
    '{n} not run': '{n}項目未実施', 'and {n} more in the JSON export': 'ほか{n}件はJSONに含まれます',
    'Changes since {date}': '{date}からの変化', 'Score {before} to {after} ({delta})': 'スコア {before} → {after}（{delta}）',
    'The earlier report is for a different site ({host}).': '以前のレポートは別のサイト（{host}）のものです。',
    'One report is an outside view and the other an inside view, so only the checks that ran in both are compared.': '一方は外からの診断、もう一方はサイト内からの診断です。両方で実施した項目だけを比較しています。',
    'Fixed ({n})': '解決済み（{n}）', 'New ({n})': '新たな問題（{n}）', 'Still open: {n}. Compared {compared} checks.': '未解決：{n}件。比較した項目：{compared}件。',
    'Scripts: {added} added, {changed} changed, {removed} removed.': 'スクリプト：追加{added}件、変更{changed}件、削除{removed}件。',
    'Domain or URL to scan': '診断するドメインまたはURL', 'Scan': '診断', 'Scan this page': 'このページを診断', 'How thorough': '診断の深さ',
    'Quick': 'クイック', 'Standard': '標準', 'Deep': '詳細',
    'DNS, email and everything readable from the page. No file probes and no public-service lookups. About 10 seconds.': 'DNS、メール、ページから読み取れる項目。ファイルの確認と外部サービスの利用は行いません。約10秒。',
    'Adds certificate history, vulnerable-library lookup, file probes and a 20-page crawl. One to three minutes.': '証明書の履歴、脆弱なライブラリの照合、ファイルの確認、20ページのクロールを追加。1～3分。',
    'Adds a 200-page crawl, up to 400 subdomains and a 60-second runtime watch. Can take 15 minutes or more.': '200ページのクロール、最大400のサブドメイン、60秒間の実行時監視を追加。15分以上かかることがあります。',
    'I own this site or have permission to test it. ': 'このサイトの所有者である、またはテストの許可を得ています。',
    'Lets Hotaru request a fixed list of well-known file paths (/.git/HEAD, /.env, backups) when it runs on the site. Without this it only reads what any visitor is sent.': 'サイト上で実行したとき、決まった一覧のファイルパス（/.git/HEAD、/.env、バックアップなど）を確認します。チェックしない場合は、訪問者に送られる内容だけを読みます。',
    'Allow lookups at public services. ': '外部の公開サービスの利用を許可する。',
    'Your browser sends the domain name to {services}. DNS questions always go to Cloudflare or Google DNS over HTTPS.': 'ブラウザがドメイン名を{services}に送ります。DNSの問い合わせは常にHTTPS経由でCloudflareまたはGoogleに送られます。',
    'Starting': '開始しています', 'Scanning {target}': '{target}を診断中', 'Stop and show what was found': '止めて、ここまでの結果を表示', 'Stopping': '停止中',
    'The scan runs in this tab. Keep it open. Long scans carry on while you read other tabs, a little slower.': '診断はこのタブで動きます。タブは開いたままにしてください。別のタブを見ている間も、少し遅くなりますが続きます。',
    '{done} of {total} checks done': '{total}項目中{done}項目完了', 'The scan could not run: ': '診断を実行できませんでした：',
    'HTTPS and certificates': 'HTTPSと証明書', 'Security headers': 'セキュリティヘッダー', 'Scripts and supply chain': 'スクリプトとサプライチェーン',
    'Page content, cookies and storage': 'ページの内容、Cookie、ストレージ', 'Exposed files and disclosure': '公開されたファイルと情報の露出',
    'Email authentication': 'メール認証', 'DNS': 'DNS', 'Runtime behaviour': '実行時の動作',
    'Close': '閉じる', 'Findings and fix steps are in English.': '診断結果と対応方法は英語で表示されます。'
};

const LANGUAGES = { ja: JA };

/* Returns a function that translates an English interface string and fills in {placeholders}. */
export function translator(lang) {
    const table = LANGUAGES[String(lang || '').toLowerCase().split('-')[0]] || null;
    const tr = (text, values) => {
        const out = table && table[text] !== undefined ? table[text] : text;
        return values ? out.replace(/\{(\w+)\}/g, (m, key) => (values[key] === undefined ? m : values[key])) : out;
    };
    tr.translated = Boolean(table);
    return tr;
}
