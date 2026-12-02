-- 割り勘アプリ セキュリティ修正マイグレーション (2026-12-02)
-- 使い方: Supabase ダッシュボード > SQL Editor にこのファイル全体を貼って Run する (1回だけ)。
-- 本番グループ「精算 XN」のデータは変更しません (テーブル追加と関数差し替えのみ)。
--
--
-- 合言葉の失敗を「例外 (raise)」で返すと、そのトランザクション全体がロールバックされ、
-- 失敗回数の記録まで消えてしまう。そのため認証系RPCは例外を投げず、
-- {ok:false, error:'invalid'|'locked'|'validation'} という通常の戻り値で失敗を返す方式に変更した。
-- 通常returnならトランザクションはコミットされ、失敗回数の記録が残る。
-- ロック判定と失敗記録はサーバー側 (_auth_guard) で行うため、RPCを直接叩く攻撃者にも効く。

-- ============ 失敗回数の記録テーブル ============
create table if not exists pass_attempts (
group_id uuid primary key,
fail_count integer not null default 0,
locked_until timestamptz,
updated_at timestamptz not null default now()
);
alter table pass_attempts enable row level security;
-- ポリシーなし = 直接アクセス不可。SECURITY DEFINER 関数からのみ触る。
revoke all on table pass_attempts from anon, authenticated;

-- ============ 内部ヘルパー: 認証ガード (ok / invalid / locked を返す) ============
create or replace function _auth_guard(p_group_id uuid, p_passcode text)
returns text
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_locked timestamptz;
v_fails integer;
begin
select locked_until into v_locked from pass_attempts where group_id = p_group_id;
if v_locked is not null and v_locked > now() then
return 'locked';
end if;
if _check_pass(p_group_id, p_passcode) then
insert into pass_attempts (group_id, fail_count, locked_until, updated_at)
values (p_group_id, 0, null, now())
on conflict (group_id) do update
set fail_count = 0, locked_until = null, updated_at = now();
return 'ok';
end if;
-- 失敗: グループが実在する場合だけ数える (存在しないIDへの試行でテーブルを膨らませない)
if exists (select 1 from groups where id = p_group_id) then
insert into pass_attempts (group_id, fail_count, locked_until, updated_at)
values (p_group_id, 1, null, now())
on conflict (group_id) do update
set fail_count = pass_attempts.fail_count + 1, updated_at = now()
returning fail_count into v_fails;
if v_fails >= 10 then
update pass_attempts
set locked_until = now() + interval '15 minutes', fail_count = 0, updated_at = now()
where group_id = p_group_id;
end if;
end if;
return 'invalid';
end;
$$;

-- 内部関数を外部から直接呼べないようにする (合言葉の正誤だけを返すオラクル化の防止)
revoke execute on function _check_pass(uuid, text) from public, anon, authenticated;
revoke execute on function _auth_guard(uuid, text) from public, anon, authenticated;

-- エラー戻り値の組み立て用 (内部)
create or replace function _err(p_error text, p_message text)
returns jsonb
language sql
as $$
select jsonb_build_object('ok', false, 'error', p_error, 'message', p_message);
$$;
revoke execute on function _err(text, text) from public, anon, authenticated;

-- ============ グループ作成: 合言葉8文字以上 + 名前検証 ============
create or replace function create_group(p_name text, p_passcode text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_id uuid;
v_name text:= trim(coalesce(p_name, ''));
begin
if v_name = '' or length(v_name) > 50 then
raise exception 'invalid group name';
end if;
if length(coalesce(p_passcode, '')) < 8 or length(p_passcode) > 128 then
raise exception 'passcode must be 8-128 chars';
end if;
insert into groups (name, passcode_hash)
values (v_name, crypt(p_passcode, gen_salt('bf')))
returning id into v_id;
return v_id;
end;
$$;

-- ============ グループ状態取得 ============
create or replace function group_state(p_group_id uuid, p_passcode text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_data jsonb;
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
v_data:= jsonb_build_object(
'group', (select jsonb_build_object('id', id, 'name', name) from groups where id = p_group_id),
'members', coalesce((
select jsonb_agg(jsonb_build_object('id', id, 'name', name) order by created_at)
from members where group_id = p_group_id), '[]'::jsonb),
'expenses', coalesce((
select jsonb_agg(jsonb_build_object(
'id', e.id, 'payer_id', e.payer_id, 'title', e.title, 'amount', e.amount,
'created_at', e.created_at,
'shares', coalesce((
select jsonb_agg(jsonb_build_object('member_id', s.member_id, 'share', s.share))
from expense_shares s where s.expense_id = e.id), '[]'::jsonb)
) order by e.created_at desc)
from expenses e where e.group_id = p_group_id), '[]'::jsonb),
'settlements', coalesce((
select jsonb_agg(jsonb_build_object(
'id', id, 'from_id', from_id, 'to_id', to_id, 'amount', amount, 'created_at', created_at
) order by created_at desc)
from settlements where group_id = p_group_id), '[]'::jsonb)
);
return jsonb_build_object('ok', true, 'data', v_data);
end;
$$;

-- ============ メンバー追加 (戻り値を jsonb に変更するため drop から) ============
drop function if exists add_member(uuid, text, text);
create function add_member(p_group_id uuid, p_passcode text, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_id uuid;
v_name text:= trim(coalesce(p_name, ''));
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
if v_name = '' or length(v_name) > 50 then
return _err('validation', '名前は1〜50文字で入力してください');
end if;
if (select count(*) from members where group_id = p_group_id) >= 100 then
return _err('validation', 'メンバーは100人までです');
end if;
insert into members (group_id, name) values (p_group_id, v_name)
returning id into v_id;
return jsonb_build_object('ok', true, 'data', v_id);
end;
$$;

-- ============ メンバー名前変更 ============
drop function if exists rename_member(uuid, text, uuid, text);
create function rename_member(p_group_id uuid, p_passcode text, p_member_id uuid, p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_name text:= trim(coalesce(p_name, ''));
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
if v_name = '' or length(v_name) > 50 then
return _err('validation', '名前は1〜50文字で入力してください');
end if;
update members set name = v_name
where id = p_member_id and group_id = p_group_id;
if not found then
return _err('validation', 'メンバーが見つかりません');
end if;
return jsonb_build_object('ok', true, 'data', null);
end;
$$;

-- ============ 立て替え追加: 所属チェック + 入力検証 + 重複除去 ============
drop function if exists add_expense(uuid, text, uuid, text, integer, uuid[]);
create function add_expense(
p_group_id uuid, p_passcode text, p_payer_id uuid,
p_title text, p_amount integer, p_member_ids uuid[]
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_id uuid;
v_title text:= trim(coalesce(p_title, ''));
v_ids uuid[];
v_n integer;
v_base integer;
v_rest integer;
i integer;
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
if v_title = '' or length(v_title) > 100 then
return _err('validation', '内容は1〜100文字で入力してください');
end if;
if p_amount is null or p_amount < 1 or p_amount > 99999999 then
return _err('validation', '金額は1〜99,999,999円で入力してください');
end if;
-- 重複を除く (順序は維持)
select array_agg(id order by ord) into v_ids
from (select x as id, min(o) as ord from unnest(coalesce(p_member_ids, '{}')) with ordinality as u(x, o) group by x) s;
v_n:= coalesce(array_length(v_ids, 1), 0);
if v_n = 0 then
return _err('validation', '割り勘する人を選んでください');
end if;
-- 支払い者と対象が全員このグループのメンバーか
if not exists (select 1 from members where id = p_payer_id and group_id = p_group_id) then
return _err('validation', '払った人がこのグループのメンバーではありません');
end if;
if (select count(*) from members where group_id = p_group_id and id = any(v_ids)) <> v_n then
return _err('validation', '割り勘の対象にこのグループ以外のメンバーが含まれています');
end if;
insert into expenses (group_id, payer_id, title, amount)
values (p_group_id, p_payer_id, v_title, p_amount)
returning id into v_id;
v_base:= p_amount / v_n;
v_rest:= p_amount - v_base * v_n;
for i in 1..v_n loop
insert into expense_shares (expense_id, member_id, share)
values (v_id, v_ids[i], v_base + (case when i <= v_rest then 1 else 0 end));
end loop;
return jsonb_build_object('ok', true, 'data', v_id);
end;
$$;

-- ============ 立て替え編集: 所属確認をしてから shares を触る ============
drop function if exists update_expense(uuid, text, uuid, uuid, text, integer, uuid[]);
create function update_expense(
p_group_id uuid, p_passcode text, p_expense_id uuid, p_payer_id uuid,
p_title text, p_amount integer, p_member_ids uuid[]
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_title text:= trim(coalesce(p_title, ''));
v_ids uuid[];
v_n integer;
v_base integer;
v_rest integer;
i integer;
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
-- まず対象の支出がこのグループのものか確認する (他グループの shares を触らない)
if not exists (select 1 from expenses where id = p_expense_id and group_id = p_group_id) then
return _err('validation', '記録が見つかりません');
end if;
if v_title = '' or length(v_title) > 100 then
return _err('validation', '内容は1〜100文字で入力してください');
end if;
if p_amount is null or p_amount < 1 or p_amount > 99999999 then
return _err('validation', '金額は1〜99,999,999円で入力してください');
end if;
select array_agg(id order by ord) into v_ids
from (select x as id, min(o) as ord from unnest(coalesce(p_member_ids, '{}')) with ordinality as u(x, o) group by x) s;
v_n:= coalesce(array_length(v_ids, 1), 0);
if v_n = 0 then
return _err('validation', '割り勘する人を選んでください');
end if;
if not exists (select 1 from members where id = p_payer_id and group_id = p_group_id) then
return _err('validation', '払った人がこのグループのメンバーではありません');
end if;
if (select count(*) from members where group_id = p_group_id and id = any(v_ids)) <> v_n then
return _err('validation', '割り勘の対象にこのグループ以外のメンバーが含まれています');
end if;
update expenses
set payer_id = p_payer_id, title = v_title, amount = p_amount
where id = p_expense_id and group_id = p_group_id;
delete from expense_shares where expense_id = p_expense_id;
v_base:= p_amount / v_n;
v_rest:= p_amount - v_base * v_n;
for i in 1..v_n loop
insert into expense_shares (expense_id, member_id, share)
values (p_expense_id, v_ids[i], v_base + (case when i <= v_rest then 1 else 0 end));
end loop;
return jsonb_build_object('ok', true, 'data', null);
end;
$$;

-- ============ 立て替え削除 ============
drop function if exists delete_expense(uuid, text, uuid);
create function delete_expense(p_group_id uuid, p_passcode text, p_expense_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
delete from expenses where id = p_expense_id and group_id = p_group_id;
return jsonb_build_object('ok', true, 'data', null);
end;
$$;

-- ============ 精算の記録: 所属 + 本人同士チェック ============
drop function if exists add_settlement(uuid, text, uuid, uuid, integer);
create function add_settlement(
p_group_id uuid, p_passcode text, p_from_id uuid, p_to_id uuid, p_amount integer
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
v_id uuid;
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
if p_from_id = p_to_id then
return _err('validation', '払った人と受け取った人が同じです');
end if;
if p_amount is null or p_amount < 1 or p_amount > 99999999 then
return _err('validation', '金額は1〜99,999,999円で入力してください');
end if;
if not exists (select 1 from members where id = p_from_id and group_id = p_group_id)
or not exists (select 1 from members where id = p_to_id and group_id = p_group_id) then
return _err('validation', '精算の相手がこのグループのメンバーではありません');
end if;
insert into settlements (group_id, from_id, to_id, amount)
values (p_group_id, p_from_id, p_to_id, p_amount)
returning id into v_id;
return jsonb_build_object('ok', true, 'data', v_id);
end;
$$;

-- ============ 精算の削除 ============
drop function if exists delete_settlement(uuid, text, uuid);
create function delete_settlement(p_group_id uuid, p_passcode text, p_settlement_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
delete from settlements where id = p_settlement_id and group_id = p_group_id;
return jsonb_build_object('ok', true, 'data', null);
end;
$$;

-- ============ 合言葉の変更 (既存グループの8文字化用) ============
create or replace function change_passcode(p_group_id uuid, p_passcode text, p_new_passcode text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
v_auth text:= _auth_guard(p_group_id, p_passcode);
begin
if v_auth = 'locked' then return _err('locked', '試行回数が上限に達しました。15分ほど待ってからお試しください'); end if;
if v_auth <> 'ok' then return _err('invalid', '合言葉が違います'); end if;
if length(coalesce(p_new_passcode, '')) < 8 or length(p_new_passcode) > 128 then
return _err('validation', '新しい合言葉は8〜128文字にしてください');
end if;
update groups set passcode_hash = crypt(p_new_passcode, gen_salt('bf')) where id = p_group_id;
return jsonb_build_object('ok', true, 'data', null);
end;
$$;

-- ============ 実行権限 (新しい署名へ付け直す) ============
grant execute on function group_state(uuid, text) to anon;
grant execute on function add_member(uuid, text, text) to anon;
grant execute on function rename_member(uuid, text, uuid, text) to anon;
grant execute on function add_expense(uuid, text, uuid, text, integer, uuid[]) to anon;
grant execute on function update_expense(uuid, text, uuid, uuid, text, integer, uuid[]) to anon;
grant execute on function delete_expense(uuid, text, uuid) to anon;
grant execute on function add_settlement(uuid, text, uuid, uuid, integer) to anon;
grant execute on function delete_settlement(uuid, text, uuid) to anon;
grant execute on function change_passcode(uuid, text, text) to anon;
-- create_group は戻り値 uuid のまま (既存の grant が効く)
