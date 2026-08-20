# -*- coding: utf-8 -*-
"""直播数据看板系统 · 后端服务（Python 标准库，无外部依赖）。

功能：
  - 添加在线数据表链接（飞书 wiki / 表格 URL）-> 在线直读 + 解析 + 计分，生成独立直播间看板
  - 数据刷新直接读取在线表数据计算（sheets +csv-get），不经过导出文件；本地 base.csv 仅作离线回退缓存
  - 每个直播间按滚动月自动归集，并支持手动新建打分周期
  - 主播 / 导播 分开排名与计分
  - 数据刷新状态追踪

运行： python3 server.py  （默认 http://0.0.0.0:8765 ，局域网内任意浏览器直接访问）
"""
import csv, io, json, os, sys, subprocess, datetime, hashlib, secrets, socket, time, shutil, threading
from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
import engine, store

PORT = int(os.environ.get('PORT') or 8765)   # 云平台通过 PORT 环境变量注入端口
HOST = os.environ.get('HOST') or '0.0.0.0'   # 监听全部网卡：局域网内其他设备浏览器直接访问，无需安装任何软件

# ------------------------- lark-cli 定位 -------------------------
def _find_lark_bin():
    """自动定位 lark-cli 可执行文件：LARK_BIN 环境变量优先，其次探测常见安装位置。

    兼容多平台：macOS/Linux 下为无扩展名 shell 脚本或 bin/lark-cli；
    Windows 下为 lark-cli（sh 脚本）/ lark-cli.cmd / lark-cli.exe。
    """
    cands = []
    env = os.environ.get('LARK_BIN') or ''
    if env:
        cands.append(env)
    home = os.path.expanduser('~')
    pkg = os.path.join(home, '.workbuddy', 'binaries', 'node', 'cli-connector-packages')
    for base_dir in (pkg, os.path.join(pkg, 'bin')):
        for name in ('lark-cli', 'lark-cli.cmd', 'lark-cli.exe'):
            cands.append(os.path.join(base_dir, name))
    for c in cands:
        if c and os.path.exists(c):
            return c
    # 兜底：递归搜索 ~/.workbuddy 下的 lark-cli*
    root = os.path.join(home, '.workbuddy')
    if os.path.isdir(root):
        for dirpath, _dirs, files in os.walk(root):
            for fn in sorted(files):
                if fn.startswith('lark-cli'):
                    return os.path.join(dirpath, fn)
    return env

LARK_BIN = _find_lark_bin()
# Windows 下无扩展名文件通常是 sh 脚本，subprocess 无法直接执行，需用 sh 包裹；
# .cmd/.bat 需用 cmd /c 执行。
def _lark_invocation(binpath):
    if not binpath:
        return None
    low = binpath.lower()
    if low.endswith(('.cmd', '.bat')):
        return ['cmd', '/c', binpath]
    try:
        with open(binpath, 'r', encoding='utf-8', errors='ignore') as f:
            first = (f.readline() or '').strip()
    except Exception:
        first = ''
    if first.startswith('#!'):
        return ['sh', binpath]
    return [binpath]

LARK_CMD = _lark_invocation(LARK_BIN)

# ------------------------- 用户 / 权限体系 -------------------------
USERS_FILE = os.environ.get('USERS_FILE') or os.path.join(BASE, 'users.json')
SESSIONS = {}          # token -> {username, role, exp}
SESSION_TTL = 72 * 3600          # 72 小时内免重复登录
ROLES = ('admin', 'viewer')      # 可扩展：后续新增角色只需在此定义并在权限判断处放行
LEAD_NAME = '倪金淼'             # 第一项目负责人：首次注册即自动开通全部权限

def _hash_pw(pw, salt):
    return hashlib.sha256((salt + str(pw)).encode('utf-8')).hexdigest()

def _load_users():
    if os.path.exists(USERS_FILE):
        try:
            data = json.load(open(USERS_FILE, encoding='utf-8'))
        except Exception:
            data = None
        if isinstance(data, dict) and isinstance(data.get('users'), list):
            # 兼容旧版本账号（无姓名/手机号/状态字段）：自动迁移为已开通状态
            for u in data['users']:
                u.setdefault('name', u.get('username', ''))
                u.setdefault('phone', '')
                u.setdefault('status', 'active')
            return data
    return {'users': []}

def _save_users(data):
    d = os.path.dirname(USERS_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    json.dump(data, open(USERS_FILE, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)

def _find_user(data, username):
    for u in data.get('users', []):
        if u.get('username') == username:
            return u
    return None

def _find_by_login(data, ident):
    """登录标识：姓名或手机号均可。"""
    ident = (ident or '').strip()
    for u in data.get('users', []):
        if u.get('username') == ident or (u.get('phone') and u.get('phone') == ident):
            return u
    return None

def _users_view(data):
    """用户列表视图（待审核排前）。"""
    us = sorted(data['users'], key=lambda x: x.get('status') != 'pending')
    return [{'username': x['username'], 'name': x.get('name', x['username']),
             'phone': x.get('phone', ''), 'role': x.get('role', 'viewer'),
             'status': x.get('status', 'active'),
             'lead': x.get('name') == LEAD_NAME,
             'created_at': x.get('created_at', '')} for x in us]

def _new_session(username, role):
    tok = secrets.token_hex(16)
    SESSIONS[tok] = {'username': username, 'role': role, 'exp': time.time() + SESSION_TTL}
    # 顺手清理过期会话
    now = time.time()
    for k in [k for k, v in SESSIONS.items() if v['exp'] < now]:
        SESSIONS.pop(k, None)
    return tok

def lan_ips():
    """本机局域网 IPv4 地址（供启动提示打印访问入口）。"""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith('127.'):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def lark_env():
    env = os.environ.copy()
    bindir = os.path.dirname(LARK_BIN) if LARK_BIN else ''
    if bindir:
        env['PATH'] = bindir + os.pathsep + env.get('PATH', '')
    return env

def run_lark(args, timeout=180, cwd=None):
    """运行 lark-cli。注意：失败时退出码也可能为 0，必须解析输出 JSON 的 ok 字段。"""
    if not LARK_CMD:
        return False, '未找到 lark-cli，请设置 LARK_BIN 环境变量指向 lark-cli 可执行文件'
    try:
        p = subprocess.run(LARK_CMD + args, capture_output=True, text=True,
                           env=lark_env(), timeout=timeout, cwd=cwd)
        out = p.stdout + p.stderr
        ok = p.returncode == 0
        if ok:
            j = _parse_lark_json(out)
            if isinstance(j, dict) and 'ok' in j:
                ok = bool(j['ok'])
                if not ok:
                    out = json.dumps(j, ensure_ascii=False)
        return ok, out
    except Exception as e:
        return False, str(e)

def _parse_lark_json(outp):
    """从 lark-cli 输出中解析 JSON（优先整体解析，失败则找最后一个完整 JSON 块）。"""
    try:
        return json.loads(outp)
    except Exception:
        idx = outp.rfind('{')
        while idx != -1:
            try:
                return json.loads(outp[idx:])
            except Exception:
                idx = outp.rfind('{', 0, idx)
    return None

# ------------------------- 子表（年份）管理 -------------------------
def room_sheets(room):
    """房间的子表列表 [{id, label, key}]。

    - 优先读取 room.sheets（新多子表配置，每个子表可带年份标签）
    - 兼容旧版单一 sheet_id（key='legacy'，数据沿用房间根目录缓存）
    """
    out = []
    for s in room.get('sheets') or []:
        sid = (s.get('id') or '').strip()
        if sid:
            out.append({'id': sid,
                        'label': (s.get('label') or sid).strip(),
                        'key': 's_' + hashlib.sha1(sid.encode('utf-8')).hexdigest()[:8]})
    legacy = (room.get('sheet_id') or '').strip()
    if not out and legacy:
        out.append({'id': legacy, 'label': '', 'key': 'legacy'})
    return out

def default_sheet(room):
    sheets = room_sheets(room)
    return sheets[0] if sheets else None

def sheet_dir(rid, sheet=None):
    """该子表的缓存目录：legacy 沿用房间根目录，其余为 data/<rid>/s_<hash>/。"""
    d = store.room_dir(rid)
    key = (sheet or {}).get('key')
    if key and key != 'legacy':
        d = os.path.join(d, key)
        os.makedirs(d, exist_ok=True)
    return d

def _sheet_revision(room, sheet):
    """读取该子表的上次同步版本号（兼容旧版单值 last_revision）。"""
    key = (sheet or {}).get('key')
    revs = room.get('last_revisions') or {}
    if key and key in revs:
        return revs.get(key)
    return room.get('last_revision')

def _set_sheet_revision(rid, sheet, rev):
    key = (sheet or {}).get('key')
    if not key:
        return
    room = store.get_room(rid)
    if not room:
        return
    revs = dict(room.get('last_revisions') or {})
    revs[key] = rev
    store.update_room(rid, last_revisions=revs)

def resolve_sheet_id(room, sheet_id=None):
    """确定子表ID：显式 sheet_id 优先，其次房间 sheet_id / sheets 配置，最后取工作簿首个子表。返回 (sheet_id, err)。"""
    url = room.get('feishu_url', '')
    if not url:
        return None, '未配置在线数据表链接'
    sid = (sheet_id or '').strip()
    if not sid:
        sid = (room.get('sheet_id', '') or '').strip()
    if not sid:
        for s in room.get('sheets') or []:
            sid = (s.get('id') or '').strip()
            if sid:
                break
    if sid:
        return sid, None
    ok, outp = run_lark(['sheets', '+workbook-info', '--url', url, '--as', 'user'], timeout=30)
    if ok:
        j = _parse_lark_json(outp)
        if j:
            sheets = (j.get('data', {}) or {}).get('sheets', []) or j.get('sheets', [])
            if sheets:
                sid = sheets[0].get('sheet_id') or sheets[0].get('sheetId') or ''
                if sid:
                    return sid, None
    return None, '无法确定子表 ID（请在链接中附加 sheet 参数或手动指定子表ID）'

def get_online_revision(room, sheet_id=None):
    """查询在线表当前版本号（workbook revision，任何编辑都会自增）。
    用于轻量检测在线表是否有更新。返回 revision 或 None（查询失败时不阻断看板）。"""
    url = room.get('feishu_url', '')
    if not url:
        return None
    sid, _ = resolve_sheet_id(room, sheet_id)
    if not sid:
        return None
    ok, outp = run_lark(['sheets', '+workbook-info', '--url', url, '--as', 'user'], timeout=30)
    if not ok:
        return None
    j = _parse_lark_json(outp)
    if not j:
        return None
    rev = (j.get('data', {}) or {}).get('revision')
    return rev if isinstance(rev, int) else None

def fetch_online_rows(room, sheet_id=None):
    """在线直读：通过 sheets +csv-get 直接读取在线表数据为二维行数组（不经过导出文件）。

    返回 (ok, rows_or_errmsg, revision)。revision 取自 csv-get 返回的 data.revision，
    无需再单独调用 +workbook-info 查询，省去一次 lark-cli 往返（约 5~7s）。
    """
    sheet_id, err = resolve_sheet_id(room, sheet_id)
    if not sheet_id:
        return False, err, None
    ok, outp = run_lark(['sheets', '+csv-get', '--url', room.get('feishu_url', ''),
                         '--sheet-id', sheet_id, '--include-row-prefix=false',
                         '--as', 'user'], timeout=240)
    if not ok:
        return False, '在线直读失败：' + (outp[-300:] or '未知错误'), None
    j = _parse_lark_json(outp)
    if not j or not isinstance(j, dict):
        return False, '在线直读返回解析失败', None
    data = j.get('data', {}) or {}
    if data.get('has_more'):
        return False, '在线表数据量超出单次读取上限，已截断，请缩小子表范围', None
    csv_text = data.get('annotated_csv', '') or ''
    try:
        rows = list(csv.reader(io.StringIO(csv_text)))
    except Exception as e:
        return False, '在线表 CSV 解析失败：' + str(e), None
    rows = [r for r in rows if r and any((c or '').strip() for c in r)]
    if not rows:
        return False, '在线表无有效数据', None
    return True, rows, data.get('revision')

def cache_rows(rid, rows, sheet=None):
    """把在线直读的行数据写入对应子表的本地缓存 base.csv（仅作离线回退，计算不依赖它）。"""
    d = sheet_dir(rid, sheet)
    try:
        with open(os.path.join(d, 'base.csv'), 'w', encoding='utf-8-sig', newline='') as f:
            csv.writer(f).writerows(rows)
        return True
    except Exception:
        return False

def sync_room(rid, sheet=None):
    """统一刷新链路（按子表）：在线直读 -> 计分；在线失败回退该子表本地缓存。返回 (ok, msg, source)。

    只读在线表数据，绝不写入/修改在线表。
    """
    room = store.get_room(rid)
    if not room:
        return False, '房间不存在', None
    if sheet is None:
        sheet = default_sheet(room)
    rows = None
    source = 'local'
    if room.get('feishu_url'):
        store.update_room(rid, last_sync_status='同步中')
        # csv-get 已自带 revision，无需再单独查询 +workbook-info（省一次 lark-cli 往返）
        ok, res, rev = fetch_online_rows(room, (sheet or {}).get('id'))
        if ok:
            rows = res
            source = 'online'
            cache_rows(rid, rows, sheet)
            if rev is not None:
                _set_sheet_revision(rid, sheet, rev)
        else:
            base = os.path.join(sheet_dir(rid, sheet), 'base.csv')
            if not os.path.exists(base):
                return False, res, None
            # 在线失败但有本地缓存 -> 回退
    if rows is None:
        base = os.path.join(sheet_dir(rid, sheet), 'base.csv')
        if not os.path.exists(base):
            return False, '无在线链接且本地缓存缺失，请先配置在线数据表链接', None
    ok, res = recompute(rid, rows=rows, sheet=sheet)
    if not ok:
        return False, str(res), source
    return True, res, source

def auto_sync_if_changed(rid, sheet=None):
    """看板数据自动同步（按子表）：检查在线表版本号，与上次同步时不一致（或本地无计分缓存）则自动重算。

    版本号查询失败时不阻断看板（直接用本地缓存展示）。
    返回 (did_sync, note)。
    """
    room = store.get_room(rid)
    if not room or not room.get('feishu_url'):
        return False, ''
    if sheet is None:
        sheet = default_sheet(room)
    sp = os.path.join(sheet_dir(rid, sheet), 'scores.json')
    has_cache = os.path.exists(sp)
    rev = get_online_revision(room, (sheet or {}).get('id'))
    if rev is None:
        # 查不到版本号：本地无缓存时仍尝试同步，有缓存时保守沿用
        if has_cache:
            return False, ''
    elif has_cache and rev == _sheet_revision(room, sheet):
        return False, ''   # 在线表无变化，用缓存即可
    ok, msg, source = sync_room(rid, sheet)
    if not ok:
        return False, '自动同步失败：' + str(msg)[:100]
    store.update_room(rid, last_synced_at=datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
                      last_sync_status='已同步（在线直读）' if source == 'online' else '已同步（本地缓存）')
    return True, '在线表有更新，已自动重新计算' if source == 'online' else '已按本地缓存重算'

# ------------------------- 后台同步任务（异步刷新，避免看板阻塞） -------------------------
# 在线直读（lark-cli 拉取 + 计分）耗时可达数十秒，同步执行会让看板长时间处于加载态。
# 这里统一改为后台线程执行：scores 接口秒开本地缓存，刷新接口立即返回，前端轮询状态。
_SYNC_LOCK = threading.Lock()
_SYNC_TASKS = {}      # (rid, sheet_key) -> {status, msg, synced, source, started_at, finished_at}
_LAST_CHECK = {}      # (rid, sheet_key) -> 上次后台版本检查时间戳（秒）
_AUTO_CHECK_INTERVAL = 30.0   # 打开看板时后台版本检查最短间隔，避免频繁拉起 lark-cli

def _task_key(rid, sheet):
    return (rid, ((sheet or {}).get('key') or 'legacy'))

def _sync_worker(rid, sheet, mode):
    """后台同步线程体：mode='full' 全量在线同步；mode='auto' 版本变化检测后按需同步。"""
    key = _task_key(rid, sheet)
    status, msg, synced, source = 'done', '', False, None
    try:
        if mode == 'full':
            ok, res, source = sync_room(rid, sheet)
            synced = ok
            if ok:
                msg = '已同步（在线直读）' if source == 'online' else '已同步（本地缓存）'
                store.update_room(rid, last_synced_at=datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
                                  last_sync_status=msg)
            else:
                msg = '同步失败：' + str(res)[:80]
                status = 'error'
                store.update_room(rid, last_sync_status=msg)
        else:
            did, note = auto_sync_if_changed(rid, sheet)
            ok, msg, source, synced = True, (note or '已是最新，无需同步'), 'auto', did
        with _SYNC_LOCK:
            _SYNC_TASKS[key] = {'status': status if mode == 'full' else ('done' if ok else 'error'),
                                'msg': msg, 'synced': synced, 'source': source,
                                'started_at': _SYNC_TASKS[key].get('started_at', ''),
                                'finished_at': datetime.datetime.now().strftime('%H:%M:%S')}
    except Exception as e:
        with _SYNC_LOCK:
            _SYNC_TASKS[key] = {'status': 'error', 'msg': str(e)[:200], 'synced': False,
                                'source': None,
                                'started_at': _SYNC_TASKS[key].get('started_at', ''),
                                'finished_at': datetime.datetime.now().strftime('%H:%M:%S')}

def trigger_sync(rid, sheet=None, mode='full'):
    """启动后台同步任务。该子表已在同步中时返回 (False, 'already_running')；否则返回 (True, None)。"""
    room = store.get_room(rid)
    if not room:
        return False, '房间不存在'
    if sheet is None:
        sheet = default_sheet(room)
    key = _task_key(rid, sheet)
    with _SYNC_LOCK:
        if _SYNC_TASKS.get(key, {}).get('status') == 'running':
            return False, 'already_running'
        _SYNC_TASKS[key] = {'status': 'running', 'msg': '', 'synced': False,
                            'source': None,
                            'started_at': datetime.datetime.now().strftime('%H:%M:%S'),
                            'finished_at': ''}
    threading.Thread(target=_sync_worker, args=(rid, sheet, mode), daemon=True).start()
    return True, None

def sync_status(rid, sheet=None):
    """查询该子表的同步任务状态。无任务（含已完成被清理）返回 idle。"""
    room = store.get_room(rid)
    if not room:
        return {'status': 'idle'}
    if sheet is None:
        sheet = default_sheet(room)
    key = _task_key(rid, sheet)
    with _SYNC_LOCK:
        st = dict(_SYNC_TASKS.get(key) or {})
    if not st:
        return {'status': 'idle'}
    st['status'] = st.get('status') or 'idle'
    return st

def maybe_auto_check(rid, sheet=None, force=False):
    """看板打开时轻量后台检查：只读在线表版本号，与上次同步时比较；有变化或本地无缓存时才触发全量同步。

    关键：版本探测在独立线程中只读执行，<b>不占用同步槽</b>，因此不会阻塞用户手动点「刷新」。
    带 30s 间隔节流，避免频繁拉起 lark-cli。
    """
    room = store.get_room(rid)
    if not room or not room.get('feishu_url'):
        return
    if sheet is None:
        sheet = default_sheet(room)
    key = _task_key(rid, sheet)
    now = time.time()
    if not force and now - _LAST_CHECK.get(key, 0) < _AUTO_CHECK_INTERVAL:
        return
    _LAST_CHECK[key] = now

    def _probe():
        # 只读探测：对比在线版本号，仅在确有必要（变化/无缓存/查不到版本）时才占槽做全量同步
        sp = os.path.join(sheet_dir(rid, sheet), 'scores.json')
        rev = get_online_revision(room, (sheet or {}).get('id'))
        if rev is None:
            if os.path.exists(sp):
                return  # 查不到版本且有缓存：保守沿用，不占槽
        elif os.path.exists(sp) and rev == _sheet_revision(room, sheet):
            return  # 在线表无变化：用缓存即可，不占槽
        trigger_sync(rid, sheet, mode='full')

    threading.Thread(target=_probe, daemon=True).start()

def _sheet_default_year(label):
    """从子表年份标签解析默认年份（如 '2025' -> 2025）；非年份标签返回 None。"""
    s = (label or '').strip()
    if s.isdigit() and 2000 <= int(s) <= 2100:
        return int(s)
    return None

def recompute(rid, rows=None, sheet=None):
    """解析底表数据（在线直读 rows 或对应子表本地缓存 base.csv）+ 计算计分，写入该子表 scores.json。

    返回 (ok, scores_or_msg)。
    """
    room = store.get_room(rid)
    if not room:
        return False, '房间不存在'
    if sheet is None:
        sheet = default_sheet(room)
    d = sheet_dir(rid, sheet)
    base = os.path.join(d, 'base.csv')
    source_file = base
    if rows is None:
        if not os.path.exists(base):
            return False, '底表数据缺失，请先刷新/链接'
        rows = list(csv.reader(open(base, encoding='utf-8-sig')))
    else:
        source_file = 'online:' + (room.get('feishu_url', '') or '')
    # 子表年份标签（如 '2025'）作为「X月X日」无年份日期的默认年份
    default_year = _sheet_default_year((sheet or {}).get('label')) or 2026
    try:
        sessions = engine.parse_rows(rows, default_year=default_year)
    except Exception as e:
        return False, '解析失败：' + str(e)
    if not sessions:
        return False, '底表无有效场次数据'
    scores = engine.build_room_scores(sessions, room.get('hosts') or {},
                                      room.get('directors') or {},
                                      room.get('manual_periods') or [],
                                      room.get('rules') or {})
    s = sheet or {}
    scores['room'] = {'id': rid, 'name': room['name'],
                      'feishu_url': room.get('feishu_url', ''),
                      'source_file': source_file,
                      'sheet_id': s.get('id', ''), 'sheet_label': s.get('label', '')}
    scores_path = os.path.join(d, 'scores.json')
    json.dump(scores, open(scores_path, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    return True, scores

def recompute_all(rid):
    """重算该房间全部已缓存底表的子表（周期/名单/规则变更后的级联重算）。返回 (ok, msg)。"""
    room = store.get_room(rid)
    if not room:
        return False, '房间不存在'
    errors, ok_any = [], False
    for s in room_sheets(room):
        base = os.path.join(sheet_dir(rid, s), 'base.csv')
        if os.path.exists(base):
            ok_any = True
            ok, res = recompute(rid, sheet=s)
            if not ok:
                errors.append(str(res))
    if not ok_any:
        return False, '底表数据缺失，请先刷新/链接'
    if errors:
        return False, '；'.join(errors)
    return True, 'ok'

def room_summary(rid):
    room = store.get_room(rid)
    if not room:
        return None
    sdef = default_sheet(room)
    d = sheet_dir(rid, sdef)
    sp = os.path.join(d, 'scores.json')
    periods = []
    if os.path.exists(sp):
        sc = json.load(open(sp, encoding='utf-8'))
        periods = [{'label': p['label'], 'kind': p['kind'],
                    'start': p['start'], 'end': p['end']} for p in sc.get('periods', [])]
    return {
        'id': rid, 'name': room['name'], 'feishu_url': room.get('feishu_url', ''),
        'created_at': room.get('created_at'),
        'last_synced_at': room.get('last_synced_at'),
        'last_sync_status': room.get('last_sync_status'),
        'periods': periods,
        'manual_periods': room.get('manual_periods', []),
        'sheets': room_sheets(room),
    }

# ------------------------- HTTP 处理 -------------------------
# 追加允许的前端跨域来源（逗号分隔的完整 origin 或裸域名），用于 Vercel 自定义域名等。
# 例： ALLOWED_ORIGINS=https://board.example.com,board-preview.example.com
_EXTRA_ORIGINS = [o.strip() for o in (os.environ.get('ALLOWED_ORIGINS') or '').split(',') if o.strip()]

def _allowed_origin(origin):
    """跨域白名单：静态托管前端（html2.link / Vercel 等）访问云端后端时放行。
    同源请求无 Origin 头，返回 None（不加 CORS 头）。"""
    if not origin:
        return None
    try:
        host = urlparse(origin).hostname or ''
    except Exception:
        return None
    if not host:
        return None
    if host == 'html2.link' or host.endswith('.html2.link'):
        return origin
    # Vercel 托管前端（含 production 域名与 preview 部署子域名 *.vercel.app）
    if host == 'vercel.app' or host.endswith('.vercel.app'):
        return origin
    if host in ('localhost', '127.0.0.1') or host.endswith('.railway.app'):
        return origin
    # 环境变量 ALLOWED_ORIGINS 追加的自定义来源（完整 origin 或裸域名精确匹配）
    if origin in _EXTRA_ORIGINS or host in _EXTRA_ORIGINS:
        return origin
    return None

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, body=None, ctype='application/json; charset=utf-8', cookie=None):
        if body is not None and isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Cache-Control', 'no-store, max-age=0')
        org = _allowed_origin(self.headers.get('Origin'))
        if org:
            # 允许静态托管前端（携带 Cookie 凭证）跨域访问本 API
            self.send_header('Access-Control-Allow-Origin', org)
            self.send_header('Access-Control-Allow-Credentials', 'true')
            self.send_header('Vary', 'Origin')
        self.send_header('Content-Length', str(len(body) if body is not None
                          else len(json.dumps(obj, ensure_ascii=False).encode('utf-8'))))
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        if obj is not None:
            self.wfile.write(json.dumps(obj, ensure_ascii=False).encode('utf-8'))
        elif body is not None:
            self.wfile.write(body)

    def do_OPTIONS(self):
        """CORS 预检请求：静态托管前端跨域调用 API 时浏览器会先发 OPTIONS。"""
        org = _allowed_origin(self.headers.get('Origin'))
        if not org:
            self._send(403, {'error': 'origin not allowed'})
            return
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', org)
        self.send_header('Access-Control-Allow-Credentials', 'true')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.send_header('Access-Control-Max-Age', '86400')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _auth_user(self):
        """从 Cookie 中解析会话令牌，返回会话 dict 或 None。"""
        tok = None
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'sid':
                tok = v
        if not tok or tok not in SESSIONS:
            return None
        s = SESSIONS[tok]
        if s['exp'] < time.time():
            SESSIONS.pop(tok, None)
            return None
        return s

    def _read_json(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        if not n:
            return {}
        return json.loads(self.rfile.read(n).decode('utf-8'))

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        # ---- 无需登录的静态资源 ----
        if path == '/' or path == '/index.html':
            self._serve_index()
            return
        if path == '/favicon.ico':
            self._send(200, body='', ctype='image/x-icon')
            return
        # ---- 会话信息：未登录返回 401，前端据此弹出登录页 ----
        if path == '/api/me':
            s = self._auth_user()
            if not s:
                self._send(401, {'error': '未登录'})
            else:
                self._send(200, {'username': s['username'], 'role': s['role']})
            return
        # ---- 以下接口均需登录（管理员 / 普通用户均可读） ----
        s = self._auth_user()
        if not s:
            self._send(401, {'error': '请先登录'})
            return
        if path == '/api/rooms':
            self._send(200, {'rooms': [room_summary(r) for r in store.list_rooms()]})
        elif path.startswith('/api/rooms/') and path.endswith('/scores'):
            rid = path[len('/api/rooms/'):-len('/scores')]
            q = parse_qs(u.query)
            sheet = self._resolve_sheet(rid, (q.get('sheet') or [''])[0])
            if not store.get_room(rid):
                self._send(404, {'error': '房间不存在'})
                return
            sp = os.path.join(sheet_dir(rid, sheet), 'scores.json')
            if not os.path.exists(sp):
                # 首次同步：后台拉取在线底表并计分，立即返回同步中提示，前端轮询加载
                maybe_auto_check(rid, sheet, force=True)
                self._send(200, {'syncing': True, 'error': '正在从在线底表同步数据…'})
                return
            # 有本地缓存：秒开返回；后台节流检查在线表版本，有变化则重算，下次打开生效
            maybe_auto_check(rid, sheet)
            sc = json.load(open(sp, encoding='utf-8'))
            self._send(200, sc)
        elif path.startswith('/api/rooms/') and path.endswith('/sync-status'):
            rid = path[len('/api/rooms/'):-len('/sync-status')]
            q = parse_qs(u.query)
            sheet = self._resolve_sheet(rid, (q.get('sheet') or [''])[0])
            self._send(200, sync_status(rid, sheet))
        elif path.startswith('/api/rooms/') and path.endswith('/config'):
            rid = path[len('/api/rooms/'):-len('/config')]
            room = store.get_room(rid)
            if not room:
                self._send(404, {'error': '房间不存在'})
            else:
                self._send(200, self._room_config(room))
        elif path.startswith('/api/rooms/') and path.endswith('/rules'):
            rid = path[len('/api/rooms/'):-len('/rules')]
            room = store.get_room(rid)
            if not room:
                self._send(404, {'error': '房间不存在'})
            else:
                self._send(200, {'rules': engine.merge_rules(room.get('rules') or {}),
                                 'custom': bool(room.get('rules')),
                                 'default_rules': engine.DEFAULT_RULES})
        elif path.startswith('/api/rooms/') and path.endswith('/periods'):
            rid = path[len('/api/rooms/'):-len('/periods')]
            room = store.get_room(rid)
            if not room:
                self._send(404, {'error': '房间不存在'})
            else:
                self._send(200, {'manual_periods': room.get('manual_periods', [])})
        elif path == '/api/users':
            # 用户列表（仅管理员）
            if s['role'] != 'admin':
                self._send(403, {'error': '需要管理员权限'})
            else:
                data = _load_users()
                self._send(200, {'users': _users_view(data)})
        else:
            self._send(404, {'error': 'not found'})

    def _serve_index(self):
        idx = os.path.join(BASE, 'public', 'index.html')
        if not os.path.exists(idx):
            self._send(500, {'error': 'index.html 缺失'})
            return
        self._send(200, body=open(idx, encoding='utf-8').read(),
                   ctype='text/html; charset=utf-8')

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        # ---- 登录 / 注册 / 登出：无需会话 ----
        if path == '/api/login':
            self._login()
            return
        if path == '/api/register':
            self._register()
            return
        if path == '/api/logout':
            self._logout()
            return
        # ---- 其余 POST 均需登录 + 管理员权限（内容更新 / 功能配置） ----
        s = self._auth_user()
        if not s:
            self._send(401, {'error': '请先登录'})
            return
        if s['role'] != 'admin':
            self._send(403, {'error': '该操作需要管理员权限，普通用户仅可浏览看板'})
            return
        if path == '/api/users':
            self._users_add()
            return
        if path == '/api/users/approve':
            self._users_approve()
            return
        if path == '/api/users/update':
            self._users_update()
            return
        if path == '/api/rooms':
            self._add_room()
        elif path.endswith('/refresh'):
            rid = path[len('/api/rooms/'):-len('/refresh')]
            q = parse_qs(u.query)
            self._refresh(rid, self._resolve_sheet(rid, (q.get('sheet') or [''])[0]))
        elif path.endswith('/config'):
            rid = path[len('/api/rooms/'):-len('/config')]
            self._update_config(rid)
        elif path.endswith('/rules'):
            rid = path[len('/api/rooms/'):-len('/rules')]
            self._update_rules(rid)
        elif path.endswith('/periods'):
            rid = path[len('/api/rooms/'):-len('/periods')]
            self._add_period(rid)
        else:
            self._send(404, {'error': 'not found'})

    def do_DELETE(self):
        u = urlparse(self.path)
        path = u.path
        # ---- 删除类操作均需登录 + 管理员权限 ----
        s = self._auth_user()
        if not s:
            self._send(401, {'error': '请先登录'})
            return
        if s['role'] != 'admin':
            self._send(403, {'error': '该操作需要管理员权限，普通用户仅可浏览看板'})
            return
        # DELETE /api/users?name=xxx   删除用户
        if path == '/api/users':
            q = parse_qs(u.query)
            self._users_delete((q.get('name') or [''])[0], s)
            return
        # DELETE /api/rooms/<id>            删除直播间（仅本地数据，不影响在线表）
        if path.startswith('/api/rooms/') and path.count('/') == 3:
            rid = path[len('/api/rooms/'):]
            self._delete_room(rid)
        # DELETE /api/rooms/<id>/periods?label=xxx   删除手动打分周期
        elif path.startswith('/api/rooms/') and path.endswith('/periods'):
            rid = path[len('/api/rooms/'):-len('/periods')]
            q = parse_qs(u.query)
            label = (q.get('label') or [''])[0]
            self._delete_period(rid, label)
        else:
            self._send(404, {'error': 'not found'})

    def _delete_room(self, rid):
        """删除直播间：仅清理本地 rooms.json 记录与 data/<rid>/ 缓存（base.csv/scores.json）。

        在线表格为第三方数据源，本系统对其只读，删除操作不会对其产生任何影响。
        """
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        deleted = store.delete_room(rid)
        self._send(200, {'deleted': True, 'name': deleted['name'],
                         'note': '已删除本地看板与缓存数据；在线表格未受任何影响'})

    def _delete_period(self, rid, label):
        """删除手动打分周期：移除周期定义并级联重算（该周期的打分展示随之消失，原始底表数据不动）。

        滚动月是按底表数据自动归集的派生周期，无法删除。
        """
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        label = (label or '').strip()
        if not label:
            self._send(400, {'error': '缺少周期名称参数 label'}); return
        ok, msg = store.remove_manual_period(rid, label)
        if not ok:
            self._send(400, {'error': msg}); return
        # 级联重算：周期及其打分展示从各子表 scores.json 中移除（底表数据不变，历史可随时重建同名周期恢复）
        if any(os.path.exists(os.path.join(sheet_dir(rid, s), 'base.csv')) for s in room_sheets(room)):
            ok2, res = recompute_all(rid)
            if not ok2:
                self._send(200, {'deleted': True, 'msg': msg,
                                 'warning': '周期已删除，但重算失败：' + str(res)[:100]})
                return
        self._send(200, {'deleted': True, 'msg': msg, 'room': room_summary(rid)})

    # ------------------------- 注册 / 登录认证 / 用户管理 -------------------------
    def _login(self):
        data = self._read_json()
        ident = (data.get('username') or '').strip()   # 姓名或手机号
        password = data.get('password') or ''
        users = _load_users()
        rec = _find_by_login(users, ident)
        if not rec or _hash_pw(password, rec['salt']) != rec['hash']:
            self._send(401, {'error': '姓名/手机号或密码错误'})
            return
        if rec.get('status') != 'active':
            self._send(403, {'error': '账号正在等待项目负责人审核，审核通过后即可登录'})
            return
        tok = _new_session(rec['username'], rec.get('role', 'viewer'))
        # 跨站前端（html2.link 静态托管）访问时，Cookie 需要 SameSite=None; Secure 才能跨域携带
        if _allowed_origin(self.headers.get('Origin')):
            cookie = f'sid={tok}; Path=/; HttpOnly; SameSite=None; Secure; Max-Age={SESSION_TTL}'
        else:
            cookie = f'sid={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}'
        self._send(200, {'username': rec['username'], 'role': rec.get('role', 'viewer')}, cookie=cookie)

    def _register(self):
        """自助注册：姓名 + 手机号 + 密码（不少于 8 位）。

        - 注册信息自动保存到 users.json，后期使用 姓名/手机号 + 密码 登录
        - 新用户需项目负责人审核通过后方可登录使用
        - 第一项目负责人（倪金淼）首次注册即自动开通全部权限
        """
        data = self._read_json()
        name = (data.get('name') or data.get('username') or '').strip()
        phone = (data.get('phone') or '').strip()
        password = data.get('password') or ''
        if not name:
            self._send(400, {'error': '请填写姓名'}); return
        if not (len(phone) == 11 and phone.isdigit()):
            self._send(400, {'error': '请填写 11 位手机号'}); return
        if len(password) < 8:
            self._send(400, {'error': '密码不少于 8 位字符'}); return
        users = _load_users()
        if _find_user(users, name):
            self._send(400, {'error': f'姓名「{name}」已注册，如忘记密码请联系项目负责人重置'}); return
        if any(x.get('phone') == phone for x in users['users']):
            self._send(400, {'error': '该手机号已注册'}); return
        is_lead = (name == LEAD_NAME and not any(x.get('name') == LEAD_NAME for x in users['users']))
        salt = secrets.token_hex(8)
        users['users'].append({
            'username': name, 'name': name, 'phone': phone,
            'salt': salt, 'hash': _hash_pw(password, salt),
            'role': 'admin' if is_lead else 'viewer',
            'status': 'active' if is_lead else 'pending',
            'created_at': datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
        })
        _save_users(users)
        if is_lead:
            self._send(200, {'ok': True, 'status': 'active', 'role': 'admin',
                             'msg': f'注册成功！您是第一项目负责人（{LEAD_NAME}），已自动开通全部权限，请登录'})
        else:
            self._send(200, {'ok': True, 'status': 'pending', 'role': 'viewer',
                             'msg': '注册成功！信息已保存，待项目负责人审核通过后即可登录使用'})

    def _users_approve(self):
        """注册审核：项目负责人（管理员）通过新用户注册。"""
        data = self._read_json()
        username = (data.get('username') or '').strip()
        users = _load_users()
        rec = _find_user(users, username)
        if not rec:
            self._send(404, {'error': f'用户「{username}」不存在'}); return
        if rec.get('status') == 'active':
            self._send(200, {'ok': True, 'msg': '该用户已通过审核'}); return
        rec['status'] = 'active'
        _save_users(users)
        self._send(200, {'ok': True, 'msg': f'已通过「{username}」的注册审核，该用户现在可以登录'})

    def _logout(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'sid':
                SESSIONS.pop(v, None)
        clear_cookie = 'sid=; Path=/; HttpOnly; SameSite=None; Secure; Max-Age=0' \
            if _allowed_origin(self.headers.get('Origin')) \
            else 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'
        self._send(200, {'ok': True}, cookie=clear_cookie)

    def _users_add(self):
        """项目负责人（管理员）直接添加用户：保存后立即可登录。"""
        data = self._read_json()
        name = (data.get('username') or data.get('name') or '').strip()
        phone = (data.get('phone') or '').strip()
        password = data.get('password') or ''
        role = data.get('role') or 'viewer'
        if not name:
            self._send(400, {'error': '请填写姓名'}); return
        if not (len(phone) == 11 and phone.isdigit()):
            self._send(400, {'error': '请填写 11 位手机号'}); return
        if len(password) < 8:
            self._send(400, {'error': '密码不少于 8 位'}); return
        if role not in ROLES:
            self._send(400, {'error': '角色应为 admin / viewer'}); return
        users = _load_users()
        if _find_user(users, name):
            self._send(400, {'error': f'姓名「{name}」已注册'}); return
        if any(x.get('phone') == phone for x in users['users']):
            self._send(400, {'error': '该手机号已注册'}); return
        salt = secrets.token_hex(8)
        users['users'].append({'username': name, 'name': name, 'phone': phone,
                               'salt': salt, 'hash': _hash_pw(password, salt),
                               'role': role, 'status': 'active',
                               'created_at': datetime.datetime.now().strftime('%Y-%m-%d %H:%M')})
        _save_users(users)
        self._send(200, {'ok': True, 'users': _users_view(users)})

    def _users_update(self):
        """修改用户角色 / 重置密码（仅管理员）。"""
        data = self._read_json()
        username = (data.get('username') or '').strip()
        if not username:
            self._send(400, {'error': '缺少用户名'}); return
        users = _load_users()
        rec = _find_user(users, username)
        if not rec:
            self._send(404, {'error': f'用户「{username}」不存在'}); return
        role = data.get('role')
        password = data.get('password')
        changed = []
        if role is not None:
            if role not in ROLES:
                self._send(400, {'error': '角色应为 admin / viewer'}); return
            if rec.get('name') == LEAD_NAME and role != 'admin':
                self._send(400, {'error': '第一项目负责人角色不可降级'}); return
            if rec.get('role') == 'admin' and role != 'admin' and \
                    sum(1 for x in users['users']
                        if x.get('role') == 'admin' and x.get('status') == 'active') <= 1:
                self._send(400, {'error': '系统至少需要保留一名管理员'}); return
            rec['role'] = role
            changed.append('角色')
        if password:
            if len(str(password)) < 8:
                self._send(400, {'error': '密码不少于 8 位'}); return
            rec['salt'] = secrets.token_hex(8)
            rec['hash'] = _hash_pw(password, rec['salt'])
            changed.append('密码')
        _save_users(users)
        # 角色变更后让该用户的其他会话失效（重新登录后生效新角色）
        if role is not None:
            for k, v in list(SESSIONS.items()):
                if v['username'] == username:
                    SESSIONS.pop(k, None)
        self._send(200, {'ok': True, 'msg': '已更新：' + '、'.join(changed) if changed else '无变更'})

    def _users_delete(self, username, cur_session):
        username = (username or '').strip()
        if not username:
            self._send(400, {'error': '缺少用户名参数 name'}); return
        if username == cur_session['username']:
            self._send(400, {'error': '不能删除当前登录用户'}); return
        users = _load_users()
        rec = _find_user(users, username)
        if not rec:
            self._send(404, {'error': f'用户「{username}」不存在'}); return
        if rec.get('name') == LEAD_NAME:
            self._send(400, {'error': '第一项目负责人不可删除'}); return
        if rec.get('role') == 'admin' and \
                sum(1 for x in users['users']
                    if x.get('role') == 'admin' and x.get('status') == 'active') <= 1:
            self._send(400, {'error': '系统至少需要保留一名管理员'}); return
        users['users'] = [x for x in users['users'] if x['username'] != username]
        _save_users(users)
        for k, v in list(SESSIONS.items()):
            if v['username'] == username:
                SESSIONS.pop(k, None)
        self._send(200, {'ok': True, 'msg': f'用户「{username}」已删除'})

    def _add_room(self):
        data = self._read_json()
        name = (data.get('name') or '').strip()
        url = (data.get('feishu_url') or '').strip()
        sheet_id = (data.get('sheet_id') or '').strip()
        sheets = data.get('sheets')
        if not name:
            self._send(400, {'error': '请填写直播间名称'})
            return
        if sheets is not None and not isinstance(sheets, list):
            self._send(400, {'error': 'sheets 应为子表列表 [{id,label}, ...]'})
            return
        clean_sheets = None
        if sheets is not None:
            clean_sheets = []
            for s in sheets:
                if isinstance(s, dict) and (s.get('id') or '').strip():
                    clean_sheets.append({'id': str(s['id']).strip(),
                                         'label': str(s.get('label') or '').strip()})
            if clean_sheets:
                sheet_id = clean_sheets[0]['id']   # 兼容旧版 sheet_id 指向首个子表
        room = store.add_room(name, url, sheet_id,
                              hosts=data.get('hosts'), directors=data.get('directors'),
                              sheets=clean_sheets)
        rid = room['id']
        # 有在线链接：后台异步同步，立即返回。避免在线直读（可达数十秒）阻塞请求，
        # 导致前端"无响应"、用户重复点击产生重复房间；前端随后轮询 sync-status 自动加载。
        if url:
            started, _reason = trigger_sync(rid, None, mode='full')
            if started:
                store.update_room(rid, last_sync_status='同步中')
            self._send(200, {'room': room_summary(rid), 'syncing': True})
            return
        # 无在线链接：本地缓存离线计分（若有缓存），均为快速本地操作，可同步执行
        ok, res, source = sync_room(rid)
        if not ok:
            self._send(200, {'room': room_summary(rid), 'synced': False,
                             'warning': '未配置在线链接，暂无数据；请在「配置」中补充在线表链接'})
            return
        store.update_room(rid, last_synced_at=datetime.datetime.now().strftime('%Y-%m-%d %H:%M'),
                          last_sync_status='已同步（本地缓存）')
        self._send(200, {'room': room_summary(rid), 'synced': True})

    def _refresh(self, rid, sheet=None):
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        started, reason = trigger_sync(rid, sheet, mode='full')
        if not started and reason == 'already_running':
            self._send(200, {'syncing': True, 'warning': '该子表正在同步中，请稍候'})
            return
        store.update_room(rid, last_sync_status='同步中')
        self._send(200, {'syncing': True, 'started': True})

    # ---------------- 房间配置 / 打分标准 ----------------
    def _resolve_sheet(self, rid, sid_param=''):
        """按前端传入的子表ID 解析 sheet dict；匹配不到或未传时回退默认（首个）子表。"""
        room = store.get_room(rid)
        if not room:
            return None
        sheets = room_sheets(room)
        if not sheets:
            return None
        sid_param = (sid_param or '').strip()
        if sid_param:
            for s in sheets:
                if s['id'] == sid_param:
                    return s
        return sheets[0]

    def _room_config(self, room):
        return {
            'id': room['id'], 'name': room['name'],
            'feishu_url': room.get('feishu_url', ''),
            'sheet_id': room.get('sheet_id', ''),
            'sheets': [{'id': s['id'], 'label': s['label']} for s in room_sheets(room)],
            'hosts': room.get('hosts') or {},
            'directors': room.get('directors') or {},
            'has_custom_rules': bool(room.get('rules')),
        }

    def _update_config(self, rid):
        """修改直播间入口配置：在线链接 / 子表列表(支持多子表=多年份) / 关联主播导播名单（各房间相互独立）。"""
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        data = self._read_json()
        name = (data.get('name') or '').strip() or room['name']
        feishu_url = (data.get('feishu_url') or '').strip()
        sheet_id = (data.get('sheet_id') or '').strip()
        sheets = data.get('sheets')
        hosts = data.get('hosts')
        directors = data.get('directors')
        if hosts is not None and not isinstance(hosts, dict):
            self._send(400, {'error': 'hosts 应为 {真名:昵称} 对象'}); return
        if directors is not None and not isinstance(directors, dict):
            self._send(400, {'error': 'directors 应为 {真名:昵称} 对象'}); return
        url_changed = feishu_url != room.get('feishu_url', '')
        update = {'name': name, 'feishu_url': feishu_url, 'sheet_id': sheet_id}
        if sheets is not None:
            if not isinstance(sheets, list):
                self._send(400, {'error': 'sheets 应为子表列表 [{id,label}, ...]'}); return
            clean = []
            for s in sheets:
                if isinstance(s, dict) and (s.get('id') or '').strip():
                    clean.append({'id': str(s['id']).strip(),
                                  'label': str(s.get('label') or '').strip()})
            # 空列表 = 恢复「自动取首个子表」；非空时同步兼容旧版 sheet_id 指向首个子表
            update['sheets'] = clean
            update['sheet_id'] = clean[0]['id'] if clean else ''
        if isinstance(hosts, dict):
            update['hosts'] = {str(k).strip(): str(v).strip() or str(k).strip()
                               for k, v in hosts.items() if str(k).strip()}
        if isinstance(directors, dict):
            update['directors'] = {str(k).strip(): str(v).strip() or str(k).strip()
                                   for k, v in directors.items() if str(k).strip()}
        store.update_room(rid, **update)
        # 名单/名称变化会影响计分 -> 基于本地底表立即重算全部子表（在线底表可在刷新时重新导出）
        if any(os.path.exists(os.path.join(sheet_dir(rid, s), 'base.csv')) for s in room_sheets(room)):
            ok, res = recompute_all(rid)
            if not ok:
                store.update_room(rid, last_sync_status='计算失败：' + str(res)[:80])
                self._send(200, {'room': self._room_config(store.get_room(rid)),
                                 'warning': res, 'synced': False}); return
        if url_changed:
            store.update_room(rid, last_sync_status='配置已更新，待刷新同步')
        self._send(200, {'room': self._room_config(store.get_room(rid)),
                         'need_refresh': url_changed, 'synced': True})

    def _update_rules(self, rid):
        """修改该直播间的计算维度与打分标准（房间级覆盖，保存后自动重算）。"""
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        data = self._read_json()
        if data.get('reset'):
            store.update_room(rid, rules={})
        else:
            rules = data.get('rules')
            if not isinstance(rules, dict):
                self._send(400, {'error': 'rules 应为对象'}); return
            merged = engine.merge_rules(rules)   # 校验 + 规整（非法项被忽略/回退默认）
            # 权重合法性检查
            try:
                wp = float(merged['weights']['perf']); wh = float(merged['weights']['hour'])
                if not (0 <= wp <= 1 and 0 <= wh <= 1):
                    raise ValueError
            except Exception:
                self._send(400, {'error': '绩效分/时长分权重应为 0~1 之间的数值'}); return
            store.update_room(rid, rules=merged)
        if not any(os.path.exists(os.path.join(sheet_dir(rid, s), 'base.csv')) for s in room_sheets(room)):
            self._send(200, {'rules': engine.merge_rules(store.get_room(rid).get('rules') or {}),
                             'custom': bool(store.get_room(rid).get('rules')),
                             'warning': '本地底表缺失，规则已保存，将在下次刷新时生效'})
            return
        ok, res = recompute_all(rid)
        if not ok:
            self._send(200, {'warning': res, 'synced': False}); return
        self._send(200, {'rules': engine.merge_rules(store.get_room(rid).get('rules') or {}),
                         'custom': bool(store.get_room(rid).get('rules')),
                         'synced': True})

    def _add_period(self, rid):
        room = store.get_room(rid)
        if not room:
            self._send(404, {'error': '房间不存在'}); return
        data = self._read_json()
        label = (data.get('label') or '').strip()
        start = (data.get('start') or '').strip()
        end = (data.get('end') or '').strip()
        if not (label and start and end):
            self._send(400, {'error': '请填写 周期名称/开始/结束'}); return
        try:
            datetime.datetime.strptime(start, '%Y-%m-%d')
            datetime.datetime.strptime(end, '%Y-%m-%d')
        except Exception:
            self._send(400, {'error': '日期格式应为 YYYY-MM-DD'}); return
        store.add_manual_period(rid, label, start, end)
        ok, res = recompute_all(rid)
        if not ok:
            self._send(200, {'warning': res, 'synced': False}); return
        self._send(200, {'room': room_summary(rid), 'synced': True})


def _bootstrap_data():
    """云端部署支持：当 DATA_DIR / USERS_FILE 通过环境变量指向持久卷时，
    首次启动（目标为空）自动从代码目录播种初始数据（直播间数据 + 用户库），
    保证重新部署不丢数据、首次部署即有内容。"""
    dd = os.environ.get('DATA_DIR') or ''
    if dd and os.path.abspath(dd) != os.path.abspath(os.path.join(BASE, 'data')):
        os.makedirs(dd, exist_ok=True)
        src = os.path.join(BASE, 'data')
        if os.path.isdir(src):
            for fn in os.listdir(src):
                s, d = os.path.join(src, fn), os.path.join(dd, fn)
                if os.path.exists(d):
                    continue
                if os.path.isdir(s):
                    shutil.copytree(s, d)
                else:
                    shutil.copy2(s, d)
    uf = os.environ.get('USERS_FILE') or ''
    if uf and not os.path.exists(uf):
        srcu = os.path.join(BASE, 'users.json')
        if os.path.exists(srcu):
            pd = os.path.dirname(uf)
            if pd:
                os.makedirs(pd, exist_ok=True)
            shutil.copy2(srcu, uf)


if __name__ == '__main__':
    _bootstrap_data()
    _load_users()
    print(f'直播数据看板系统已启动')
    print(f'  本机访问: http://127.0.0.1:{PORT}')
    for ip in lan_ips():
        print(f'  局域网访问: http://{ip}:{PORT}   （Chrome / Edge / Firefox 直接打开，无需安装任何软件）')
    print(f'  账号说明: 新用户在登录页「注册」；第一项目负责人（{LEAD_NAME}）首次注册自动开通全部权限；')
    print(f'            其余用户注册后需负责人审核通过方可登录；登录后 72 小时内免重复登录')
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
