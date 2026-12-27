<?php
declare(strict_types=1);

header('Content-Type: text/html; charset=UTF-8');
header("Content-Security-Policy: default-src 'none'; img-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
header('X-Frame-Options: DENY');

function escape(mixed $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function stop(int $status, string $message): never
{
    http_response_code($status);
    echo '<!doctype html><html lang="en"><meta charset="utf-8"><title>DMARC</title><p>'
        . escape($message) . '</p></html>';
    exit;
}

if (empty($_SERVER['REMOTE_USER']) || ($_SERVER['HTTPS'] ?? '') !== 'on') {
    stop(403, 'HTTPS and Apache authentication are required.');
}
if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
    header('Allow: GET, HEAD');
    stop(405, 'Read-only dashboard.');
}

function parameter(string $name, string $default = ''): string
{
    $value = $_GET[$name] ?? $default;
    if (!is_string($value) || strlen($value) > 253) {
        stop(400, 'Invalid query parameter.');
    }
    return $value;
}

function positiveInt(string $name, int $default, int $maximum): int
{
    $value = parameter($name, (string) $default);
    if (!preg_match('/^[1-9][0-9]{0,9}$/D', $value) || (int) $value > $maximum) {
        stop(400, 'Invalid numeric parameter.');
    }
    return (int) $value;
}

function dateParameter(string $name, string $default): DateTimeImmutable
{
    $value = parameter($name, $default);
    $date = DateTimeImmutable::createFromFormat('!Y-m-d', $value, new DateTimeZone('UTC'));
    if (!$date || $date->format('Y-m-d') !== $value
        || $value < '1970-01-01' || $value > '9998-12-31') {
        stop(400, 'Invalid date.');
    }
    return $date;
}

function query(PDO $db, string $sql, array $parameters = []): PDOStatement
{
    $statement = $db->prepare($sql);
    $statement->execute($parameters);
    return $statement;
}

function number(mixed $value): string
{
    // Keep MariaDB DECIMAL sums as strings: counts need not fit a PHP integer.
    $value = (string) ($value ?? '0');
    return preg_replace('/\B(?=(\d{3})+(?!\d))/', ',', $value) ?? $value;
}

function senderName(array $sender): string
{
    $names = json_decode($sender['hostnames'] ?? '[]', true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($names) || !array_is_list($names)
        || count(array_filter($names, 'is_string')) !== count($names)
        || ($sender['status'] === 'resolved' && !$names)) {
        throw new RuntimeException('Invalid cached sender names');
    }
    return match ($sender['status']) {
        'resolved' => implode(', ', $names),
        'not_found' => 'No reverse DNS name',
        'timeout', 'error' => 'DNS lookup unavailable',
        default => 'DNS lookup pending',
    };
}

date_default_timezone_set('UTC');
$detailId = parameter('id') !== '' ? positiveInt('id', 1, 2147483647) : null;
$groupId = parameter('group') !== '' ? positiveInt('group', 1, 2147483647) : null;
$page = positiveInt('page', 1, 1000000);
$offset = ($page - 1) * 100;
$start = dateParameter('start', gmdate('Y-m-d', time() - 29 * 86400));
$end = dateParameter('end', gmdate('Y-m-d'));
if ($end < $start || $end->getTimestamp() - $start->getTimestamp() > 365 * 86400) {
    stop(400, 'Select an ordered interval of at most 366 days.');
}
$domain = strtolower(rtrim(parameter('domain'), '.'));
if ($domain !== '' && !preg_match(
    '/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/D',
    $domain
)) {
    stop(400, 'Enter an ASCII or punycode policy domain.');
}
$filters = ['start' => $start->format('Y-m-d'), 'end' => $end->format('Y-m-d'), 'domain' => $domain];
$sortColumns = [
    'domain' => 'r.domain',
    'partner' => 'r.organization',
    'reports' => 'reports',
    'messages' => 'total',
    'dmarc_pass' => 'passed',
    'dmarc_fail' => 'failed',
    'spf_pass' => 'spf_passed',
    'spf_fail' => 'spf_failed',
    'dkim_pass' => 'dkim_passed',
    'dkim_fail' => 'dkim_failed',
    'period_start' => 'begin_epoch',
    'period_end' => 'end_epoch',
];
$sort = parameter('sort', 'domain');
$direction = parameter('direction', 'asc');
if (!isset($sortColumns[$sort]) || !in_array($direction, ['asc', 'desc'], true)) {
    stop(400, 'Invalid sort parameter.');
}

try {
    $configPath = getenv('DMARC_DASHBOARD_CONFIG') ?: '/etc/dmarc/dashboard.ini';
    $config = @parse_ini_file($configPath, false, INI_SCANNER_RAW);
    if ($config === false) {
        throw new RuntimeException('Dashboard configuration unavailable');
    }
    require_once __DIR__ . '/../app/database.php';
    $db = database($config);
    if ($detailId !== null) {
        $report = query($db, 'SELECT * FROM reports WHERE id=?', [$detailId])->fetch();
        if (!$report) {
            stop(404, 'Report not found.');
        }
        $rows = query(
            $db,
            'SELECT c.*, d.hostnames, d.status FROM records c
             LEFT JOIN sender_dns d ON d.source_ip=c.source_ip
             WHERE c.report_id=? ORDER BY c.id LIMIT 101 OFFSET ' . $offset,
            [$detailId]
        )->fetchAll();
        foreach ($rows as $index => $row) {
            $rows[$index]['sender_name'] = senderName($row);
        }
    } else {
        // Include overlapping reports whole; aggregate data cannot be prorated.
        $where = 'r.begin_epoch < ? AND r.end_epoch >= ?';
        $bindings = [$end->modify('+1 day')->getTimestamp(), $start->getTimestamp()];
        if ($domain !== '') {
            $where .= ' AND r.domain=?';
            $bindings[] = $domain;
        }
        $authenticationTotals = "
            COALESCE(SUM(CASE WHEN c.dkim='pass' OR c.spf='pass'
                THEN c.message_count ELSE 0 END),0) AS passed,
            COALESCE(SUM(CASE WHEN c.dkim='fail' AND c.spf='fail'
                THEN c.message_count ELSE 0 END),0) AS failed,
            COALESCE(SUM(CASE WHEN c.spf='pass'
                THEN c.message_count ELSE 0 END),0) AS spf_passed,
            COALESCE(SUM(CASE WHEN c.spf='fail'
                THEN c.message_count ELSE 0 END),0) AS spf_failed,
            COALESCE(SUM(CASE WHEN c.dkim='pass'
                THEN c.message_count ELSE 0 END),0) AS dkim_passed,
            COALESCE(SUM(CASE WHEN c.dkim='fail'
                THEN c.message_count ELSE 0 END),0) AS dkim_failed";
        if ($groupId !== null) {
            $group = query(
                $db,
                'SELECT domain, organization, reporter_email FROM reports WHERE id=?',
                [$groupId]
            )->fetch();
            if (!$group) {
                stop(404, 'Report group not found.');
            }
            $where .= ' AND r.domain=? AND r.organization=? AND r.reporter_email=?';
            array_push($bindings, $group['domain'], $group['organization'], $group['reporter_email']);
            $reports = query(
                $db,
                "SELECT r.id, r.report_identifier, r.begin_epoch, r.end_epoch,
                    r.published_policy, $authenticationTotals
                 FROM reports r JOIN records c ON c.report_id=r.id WHERE $where
                 GROUP BY r.id, r.report_identifier, r.begin_epoch, r.end_epoch,
                    r.published_policy
                 ORDER BY r.begin_epoch DESC, r.id DESC LIMIT 101 OFFSET " . $offset,
                $bindings
            )->fetchAll();
        } else {
            $summary = query(
                $db,
                "SELECT COUNT(DISTINCT r.id) AS reports, COALESCE(SUM(c.message_count),0) AS total,
                    $authenticationTotals
                 FROM reports r JOIN records c ON c.report_id=r.id WHERE $where",
                $bindings
            )->fetch();
            $senders = query(
                $db,
                "SELECT s.source_ip, s.total, s.failed, s.spf_failed, s.dkim_failed,
                    d.hostnames, d.status
                 FROM (
                    SELECT c.source_ip, SUM(c.message_count) AS total,
                        SUM(CASE WHEN c.dkim='fail' AND c.spf='fail'
                            THEN c.message_count ELSE 0 END) AS failed,
                        SUM(CASE WHEN c.spf='fail'
                            THEN c.message_count ELSE 0 END) AS spf_failed,
                        SUM(CASE WHEN c.dkim='fail'
                            THEN c.message_count ELSE 0 END) AS dkim_failed
                    FROM reports r JOIN records c ON c.report_id=r.id WHERE $where
                    GROUP BY c.source_ip ORDER BY total DESC, c.source_ip LIMIT 50
                 ) s LEFT JOIN sender_dns d ON d.source_ip=s.source_ip
                 ORDER BY s.total DESC, s.source_ip",
                $bindings
            )->fetchAll();
            foreach ($senders as $index => $sender) {
                $senders[$index]['sender_name'] = senderName($sender);
            }
            $partners = query(
                $db,
                "SELECT r.organization, r.reporter_email, COUNT(DISTINCT r.id) AS reports,
                    SUM(c.message_count) AS total
                 FROM reports r JOIN records c ON c.report_id=r.id WHERE $where
                 GROUP BY r.organization, r.reporter_email
                 ORDER BY total DESC, r.organization LIMIT 50",
                $bindings
            )->fetchAll();
            $groups = query(
                $db,
                "SELECT MIN(r.id) AS id, r.domain, r.organization, r.reporter_email,
                    COUNT(DISTINCT r.id) AS reports, SUM(c.message_count) AS total,
                    $authenticationTotals,
                    MIN(r.begin_epoch) AS begin_epoch, MAX(r.end_epoch) AS end_epoch
                 FROM reports r JOIN records c ON c.report_id=r.id WHERE $where
                 GROUP BY r.domain, r.organization, r.reporter_email
                 ORDER BY {$sortColumns[$sort]} $direction, r.domain, r.organization, r.reporter_email
                 LIMIT 101 OFFSET " . $offset,
                $bindings
            )->fetchAll();
            $health = query(
                $db,
                "SELECT SUM(status='failed') AS failed, MAX(processed_at) AS latest FROM messages"
            )->fetch();
        }
    }
} catch (Throwable $exception) {
    // No credentials, report content, SQL parameters or stack traces to clients/logs.
    error_log('DMARC dashboard backend failure: ' . get_class($exception));
    stop(503, 'Dashboard backend unavailable. Contact the administrator.');
}

function pagination(array $items, int $page): void
{
    $parameters = $_GET;
    echo '<nav class="d-flex gap-2 my-3" aria-label="Pagination">';
    if ($page > 1) {
        $parameters['page'] = $page - 1;
        echo '<a class="btn btn-outline-secondary btn-sm" href="?' . escape(http_build_query($parameters)) . '">Previous</a> ';
    }
    if (count($items) > 100) {
        $parameters['page'] = $page + 1;
        echo '<a class="btn btn-outline-secondary btn-sm" href="?' . escape(http_build_query($parameters)) . '">Next</a>';
    }
    echo '</nav>';
}

function sortHeader(string $key, string $label, string $sort, string $direction, array $filters, bool $rowspan = false): void
{
    $active = $key === $sort;
    $nextDirection = $active && $direction === 'asc' ? 'desc' : 'asc';
    $parameters = $filters + ['sort' => $key, 'direction' => $nextDirection];
    echo '<th scope="col"' . ($rowspan ? ' rowspan="2"' : '')
        . ($active ? ' aria-sort="' . ($direction === 'asc' ? 'ascending' : 'descending') . '"' : '')
        . '><a href="?' . escape(http_build_query($parameters)) . '">'
        . escape($label) . ($active ? ($direction === 'asc' ? ' &#9650;' : ' &#9660;') : '')
        . '</a></th>';
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>DMARC reporting dashboard</title>
    <link rel="icon" href="favicon.ico" type="image/x-icon">
    <link rel="stylesheet" href="assets/bootstrap.min.css">
    <link rel="stylesheet" href="style.css">
</head>
<body class="bg-body-tertiary">
<header class="dashboard-header text-white">
    <div class="container-xxl py-4">
        <div class="d-flex justify-content-between align-items-center gap-3 flex-wrap">
            <div>
                <p class="text-uppercase small mb-2 header-eyebrow">Mail authentication insights</p>
                <h1 class="h3 mb-1"><a class="text-white text-decoration-none" href="./">DMARC reporting dashboard</a></h1>
                <p class="mb-0 header-subtitle">A clear view of your sending domains and reporting partners.</p>
            </div>
            <span class="badge rounded-pill border border-light-subtle px-3 py-2">Read-only &middot; UTC</span>
        </div>
    </div>
</header>
<main class="container-xxl py-4">
<p class="alert alert-info small mb-4">Reports are unverified receiver claims, not proof of sender legitimacy.
DMARC passes when either aligned DKIM or aligned SPF passes; disposition is not the pass/fail result.
SPF and DKIM counts use aligned results, not raw authentication results. All times are UTC.</p>
<?php if ($detailId !== null): ?>
    <a class="btn btn-outline-secondary btn-sm mb-3" href="?<?= escape(http_build_query($filters + ($groupId === null ? [] : ['group' => $groupId]))) ?>"><?= $groupId === null ? 'Back to overview' : 'Back to reports' ?></a>
    <h2 class="h4"><?= escape($report['domain']) ?>: <?= escape($report['report_identifier']) ?></h2>
    <dl class="card card-body border-0 shadow-sm my-3">
        <dt>Reporting partner</dt><dd><?= escape($report['organization']) ?> (<?= escape($report['reporter_email']) ?>)</dd>
        <dt>Reporting period</dt><dd><?= escape(gmdate('Y-m-d H:i:s', (int) $report['begin_epoch'])) ?>
            to <?= escape(gmdate('Y-m-d H:i:s', (int) $report['end_epoch'])) ?></dd>
        <dt>Published policy</dt><dd><?= escape($report['published_policy']) ?></dd>
    </dl>
    <div class="table-responsive card border-0 shadow-sm px-3"><table class="table table-hover align-middle">
        <caption>Reported sender records (100 per page)</caption>
        <thead><tr><th>Source IP</th><th>Header From</th><th>Messages</th><th>Disposition</th><th>Aligned DKIM</th><th>Aligned SPF</th></tr></thead>
        <tbody>
        <?php foreach (array_slice($rows, 0, 100) as $row): ?>
            <tr><td><?= escape($row['source_ip']) ?><span class="d-block small text-body-secondary"><?= escape($row['sender_name']) ?></span></td><td><?= escape($row['header_from']) ?></td>
                <td><?= escape(number($row['message_count'])) ?></td><td><?= escape($row['disposition']) ?></td>
                <td><span class="badge <?= $row['dkim'] === 'pass' ? 'text-bg-success' : 'text-bg-danger' ?>"><?= escape($row['dkim']) ?></span></td>
                <td><span class="badge <?= $row['spf'] === 'pass' ? 'text-bg-success' : 'text-bg-danger' ?>"><?= escape($row['spf']) ?></span></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php pagination($rows, $page); ?>
    <details class="card card-body border-0 shadow-sm my-4"><summary>Validated report XML (including raw authentication results and override reasons)</summary>
        <pre class="small mt-3 mb-0"><?= escape($report['xml_document']) ?></pre>
    </details>
<?php elseif ($groupId !== null): ?>
    <a class="btn btn-outline-secondary btn-sm mb-3" href="?<?= escape(http_build_query($filters)) ?>">Back to overview</a>
    <h2 class="h4">Reports for <?= escape($group['domain']) ?></h2>
    <p><?= escape($group['organization']) ?> (<?= escape($group['reporter_email']) ?>)</p>
    <p class="small text-body-secondary">Reports overlapping <?= escape($start->format('Y-m-d')) ?> through <?= escape($end->format('Y-m-d')) ?>, counted in full. All times are UTC.</p>
    <div class="table-responsive card border-0 shadow-sm px-3"><table id="group-reports" class="table table-hover align-middle">
        <caption>Individual reports (100 per page); all pass/fail values are message counts.</caption>
        <thead>
            <tr><th rowspan="2" scope="col">Report</th><th rowspan="2" scope="col">Period start</th><th rowspan="2" scope="col">Period end</th><th rowspan="2" scope="col">Policy</th><th colspan="2" scope="colgroup">DMARC</th><th colspan="2" scope="colgroup">Aligned SPF</th><th colspan="2" scope="colgroup">Aligned DKIM</th></tr>
            <tr><th scope="col">Pass</th><th scope="col">Fail</th><th scope="col">Pass</th><th scope="col">Fail</th><th scope="col">Pass</th><th scope="col">Fail</th></tr>
        </thead>
        <tbody>
        <?php foreach (array_slice($reports, 0, 100) as $item): ?>
            <tr><td class="text-nowrap"><a href="?<?= escape(http_build_query($filters + ['group' => $groupId, 'id' => $item['id']])) ?>"><?= escape($item['report_identifier']) ?></a></td>
                <td class="text-nowrap"><?= escape(gmdate('Y-m-d H:i:s', (int) $item['begin_epoch'])) ?></td>
                <td class="text-nowrap"><?= escape(gmdate('Y-m-d H:i:s', (int) $item['end_epoch'])) ?></td>
                <td><span class="badge text-bg-light border"><?= escape($item['published_policy']) ?></span></td>
                <td class="text-nowrap"><?= escape(number($item['passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['failed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['spf_passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['spf_failed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['dkim_passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['dkim_failed'])) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php pagination($reports, $page); ?>
    <?php if (!$reports): ?><p class="text-body-secondary mt-3">No reports match these filters.</p><?php endif; ?>
<?php else: ?>
    <section class="card border-0 shadow-sm mb-4" aria-labelledby="filter-heading">
        <div class="card-body">
            <h2 class="h6 mb-3" id="filter-heading">Explore report activity</h2>
            <form method="get" class="row g-3 align-items-end">
                <div class="col-sm-6 col-lg-3"><label class="form-label w-100">From <input class="form-control mt-1" type="date" name="start" value="<?= escape($start->format('Y-m-d')) ?>" required></label></div>
                <div class="col-sm-6 col-lg-3"><label class="form-label w-100">Through <input class="form-control mt-1" type="date" name="end" value="<?= escape($end->format('Y-m-d')) ?>" required></label></div>
                <div class="col-sm-8 col-lg-4"><label class="form-label w-100">Policy domain <input class="form-control mt-1" name="domain" maxlength="253" placeholder="All domains" value="<?= escape($domain) ?>"></label></div>
                <div class="col-sm-4 col-lg-2"><button class="btn btn-primary w-100 mb-2" type="submit">Apply filters</button></div>
            </form>
            <p class="small text-body-secondary mb-0 mt-2">Reports overlapping the selected dates are counted in full. Domains match the published policy domain, not individual Header From subdomains.</p>
        </div>
    </section>
    <section class="row g-3 summary mb-4" aria-label="Summary">
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100"><div class="card-body"><h2>Reports</h2><strong><?= escape(number($summary['reports'])) ?></strong><p class="small text-body-secondary mb-0">Across selected domains</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100"><div class="card-body"><h2>Messages</h2><strong><?= escape(number($summary['total'])) ?></strong><p class="small text-body-secondary mb-0">Reported message volume</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-success border-4"><div class="card-body text-success"><h2>DMARC pass</h2><strong><?= escape(number($summary['passed'])) ?></strong><p class="small text-body-secondary mb-0">Aligned SPF or DKIM passes</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-danger border-4"><div class="card-body text-danger"><h2>DMARC fail</h2><strong><?= escape(number($summary['failed'])) ?></strong><p class="small text-body-secondary mb-0">Neither aligned result passes</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-success border-4"><div class="card-body text-success"><h2>Aligned SPF pass</h2><strong><?= escape(number($summary['spf_passed'])) ?></strong><p class="small text-body-secondary mb-0">SPF passes and aligns</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-danger border-4"><div class="card-body text-danger"><h2>Aligned SPF fail</h2><strong><?= escape(number($summary['spf_failed'])) ?></strong><p class="small text-body-secondary mb-0">SPF authentication or alignment fails</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-success border-4"><div class="card-body text-success"><h2>Aligned DKIM pass</h2><strong><?= escape(number($summary['dkim_passed'])) ?></strong><p class="small text-body-secondary mb-0">DKIM passes and aligns</p></div></article></div>
        <div class="col-6 col-lg-3"><article class="card border-0 shadow-sm h-100 border-start border-danger border-4"><div class="card-body text-danger"><h2>Aligned DKIM fail</h2><strong><?= escape(number($summary['dkim_failed'])) ?></strong><p class="small text-body-secondary mb-0">DKIM authentication or alignment fails</p></div></article></div>
    </section>
    <p class="small text-body-secondary">Last processed message: <?= escape($health['latest'] ?? 'No messages processed') ?>.
        Failed message receipts (all mailboxes): <?= escape(number($health['failed'])) ?>.
        Administrators should inspect importer logs and retry failures.</p>
    <h2 class="h5 mt-4 mb-3">Reports by domain and partner</h2>
    <div class="table-responsive card border-0 shadow-sm px-3"><table id="report-groups" class="table table-hover align-middle">
        <caption>100 domain/partner groups per page. Select a column heading to sort. Partners are identified by organization and contact email. All pass/fail values are message counts.</caption>
        <thead>
            <tr>
                <?php sortHeader('domain', 'Domain', $sort, $direction, $filters, true); ?>
                <?php sortHeader('partner', 'Partner', $sort, $direction, $filters, true); ?>
                <?php sortHeader('reports', 'Reports', $sort, $direction, $filters, true); ?>
                <?php sortHeader('messages', 'Messages', $sort, $direction, $filters, true); ?>
                <th colspan="2" scope="colgroup">DMARC</th><th colspan="2" scope="colgroup">Aligned SPF</th><th colspan="2" scope="colgroup">Aligned DKIM</th>
                <?php sortHeader('period_start', 'Period start', $sort, $direction, $filters, true); ?>
                <?php sortHeader('period_end', 'Period end', $sort, $direction, $filters, true); ?>
                <th rowspan="2" scope="col">Details</th>
            </tr>
            <tr>
                <?php sortHeader('dmarc_pass', 'Pass', $sort, $direction, $filters); ?>
                <?php sortHeader('dmarc_fail', 'Fail', $sort, $direction, $filters); ?>
                <?php sortHeader('spf_pass', 'Pass', $sort, $direction, $filters); ?>
                <?php sortHeader('spf_fail', 'Fail', $sort, $direction, $filters); ?>
                <?php sortHeader('dkim_pass', 'Pass', $sort, $direction, $filters); ?>
                <?php sortHeader('dkim_fail', 'Fail', $sort, $direction, $filters); ?>
            </tr>
        </thead>
        <tbody>
        <?php foreach (array_slice($groups, 0, 100) as $item): ?>
            <tr><td class="text-nowrap"><?= escape($item['domain']) ?></td>
                <td><?= escape($item['organization']) ?><span class="d-block small text-body-secondary"><?= escape($item['reporter_email']) ?></span></td>
                <td class="text-nowrap"><?= escape(number($item['reports'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['total'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['failed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['spf_passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['spf_failed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['dkim_passed'])) ?></td>
                <td class="text-nowrap"><?= escape(number($item['dkim_failed'])) ?></td>
                <td><?= escape(gmdate('Y-m-d H:i:s', (int) $item['begin_epoch'])) ?></td>
                <td><?= escape(gmdate('Y-m-d H:i:s', (int) $item['end_epoch'])) ?></td>
                <td><a href="?<?= escape(http_build_query($filters + ['group' => $item['id']])) ?>">View reports</a></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    <?php pagination($groups, $page); ?>
    <?php if (!$groups): ?><p class="text-body-secondary mt-3">No reports match these filters.</p><?php endif; ?>
    <div class="row g-4 mt-1">
    <section class="col-xl-5">
    <h2 class="h5 mb-3">Top 50 sending IPs</h2>
    <div class="table-responsive card border-0 shadow-sm px-3"><table id="top-senders" class="table table-hover align-middle">
        <thead><tr><th>Source IP</th><th>Messages</th><th>DMARC<br>fail</th><th>Aligned SPF<br>fail</th><th>Aligned DKIM<br>fail</th></tr></thead>
        <tbody>
        <?php foreach ($senders as $sender): ?>
            <tr><td><?= escape($sender['source_ip']) ?><span class="d-block small text-body-secondary"><?= escape($sender['sender_name']) ?></span></td><td><?= escape(number($sender['total'])) ?></td><td><?= escape(number($sender['failed'])) ?></td><td><?= escape(number($sender['spf_failed'])) ?></td><td><?= escape(number($sender['dkim_failed'])) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    </section>
    <section class="col-xl-7">
    <h2 class="h5 mb-3">Top 50 reporting partners</h2>
    <div class="table-responsive card border-0 shadow-sm px-3"><table class="table table-hover align-middle">
        <thead><tr><th>Partner</th><th>Contact</th><th>Reports</th><th>Messages</th></tr></thead>
        <tbody>
        <?php foreach ($partners as $partner): ?>
            <tr><td><?= escape($partner['organization']) ?></td><td><?= escape($partner['reporter_email']) ?></td>
                <td><?= escape(number($partner['reports'])) ?></td><td><?= escape(number($partner['total'])) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
    </table></div>
    </section>
    </div>
<?php endif; ?>
</main>
<footer class="container-xxl border-top py-4 small text-body-secondary">Read-only aggregate reporting. Data is retained until an administrator deletes it.</footer>
</body>
</html>
