-- 割り勘アプリ Security Advisor 警告対応パッチ (2026-12-02 第2弾)
-- 使い方: Supabase ダッシュボード > SQL Editor にこのファイル全体を貼って Run する (1回だけ)。
-- データは変更しません (関数の設定と実行権限のみ)。
--
-- 対応する警告:
--  1. Function Search Path Mutable: public._err
--     → _err を search_path 固定で作り直す (第1弾で作った際に指定が漏れていたもの)
--  2. Public Can Execute SECURITY DEFINER FUNCTION (各RPC)
--     → PUBLIC (全ロール) への実行許可を取り消し、アプリが使う anon への直接許可だけを残す。
--       アプリの動作は変わりません (画面は anon キーで呼んでいるため)。

-- ============ 1. _err の search_path 固定 ============
create or replace function _err(p_error text, p_message text)
returns jsonb
language sql
set search_path = public, extensions
as $$
  select jsonb_build_object('ok', false, 'error', p_error, 'message', p_message);
$$;
revoke execute on function _err(text, text) from public, anon, authenticated;

-- ============ 2. RPCの実行権限を anon 直接許可だけにする ============
revoke execute on function create_group(text, text) from public, authenticated;
revoke execute on function group_state(uuid, text) from public, authenticated;
revoke execute on function add_member(uuid, text, text) from public, authenticated;
revoke execute on function rename_member(uuid, text, uuid, text) from public, authenticated;
revoke execute on function add_expense(uuid, text, uuid, text, integer, uuid[]) from public, authenticated;
revoke execute on function update_expense(uuid, text, uuid, uuid, text, integer, uuid[]) from public, authenticated;
revoke execute on function delete_expense(uuid, text, uuid) from public, authenticated;
revoke execute on function add_settlement(uuid, text, uuid, uuid, integer) from public, authenticated;
revoke execute on function delete_settlement(uuid, text, uuid) from public, authenticated;
revoke execute on function change_passcode(uuid, text, text) from public, authenticated;

grant execute on function create_group(text, text) to anon;
grant execute on function group_state(uuid, text) to anon;
grant execute on function add_member(uuid, text, text) to anon;
grant execute on function rename_member(uuid, text, uuid, text) to anon;
grant execute on function add_expense(uuid, text, uuid, text, integer, uuid[]) to anon;
grant execute on function update_expense(uuid, text, uuid, uuid, text, integer, uuid[]) to anon;
grant execute on function delete_expense(uuid, text, uuid) to anon;
grant execute on function add_settlement(uuid, text, uuid, uuid, integer) to anon;
grant execute on function delete_settlement(uuid, text, uuid) to anon;
grant execute on function change_passcode(uuid, text, text) to anon;
