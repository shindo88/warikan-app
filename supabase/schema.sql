-- 立て替え・割り勘アプリ（共有版） Supabase スキーマ
-- 使い方: Supabase プロジェクトの SQL Editor にこのファイル全体を貼って実行する。
-- 設計: テーブルへの直接アクセスは RLS で全面禁止し、全操作は合言葉（パスコード）を
--       検証する RPC 関数経由のみ。関数は SECURITY DEFINER で実行される。

create extension if not exists pgcrypto;

create table if not exists groups (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  passcode_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists members (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references groups(id) on delete cascade,
  name text not null,
  created_at timestamptz not null default now()
);

create table if not exists expenses (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references groups(id) on delete cascade,
  payer_id uuid not null references members(id),
  title text not null,
  amount integer not null check (amount > 0),
  created_at timestamptz not null default now()
);

create table if not exists expense_shares (
  id uuid primary key default gen_random_uuid(),
  expense_id uuid not null references expenses(id) on delete cascade,
  member_id uuid not null references members(id),
  share integer not null check (share >= 0)
);

create table if not exists settlements (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references groups(id) on delete cascade,
  from_id uuid not null references members(id),
  to_id uuid not null references members(id),
  amount integer not null check (amount > 0),
  created_at timestamptz not null default now()
);

alter table groups enable row level security;
alter table members enable row level security;
alter table expenses enable row level security;
alter table expense_shares enable row level security;
alter table settlements enable row level security;
-- ポリシーを作らない = anon / authenticated からは直接読み書き不可。RPC 経由のみ。

-- 合言葉チェック（内部用）
create or replace function _check_pass(p_group_id uuid, p_passcode text)
returns boolean
language sql
security definer
set search_path = public, extensions
as $$
  select exists (
    select 1 from groups
    where id = p_group_id
      and passcode_hash = crypt(p_passcode, passcode_hash)
  );
$$;

-- グループ作成
create or replace function create_group(p_name text, p_passcode text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_id uuid;
begin
  if length(coalesce(p_passcode, '')) < 4 then
    raise exception 'passcode too short';
  end if;
  insert into groups (name, passcode_hash)
  values (p_name, crypt(p_passcode, gen_salt('bf')))
  returning id into v_id;
  return v_id;
end;
$$;

-- グループの全データ取得（残高計算はクライアント側）
create or replace function group_state(p_group_id uuid, p_passcode text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  return jsonb_build_object(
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
end;
$$;

-- メンバー追加
create or replace function add_member(p_group_id uuid, p_passcode text, p_name text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_id uuid;
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  insert into members (group_id, name) values (p_group_id, p_name)
  returning id into v_id;
  return v_id;
end;
$$;

-- メンバーの名前変更
create or replace function rename_member(
  p_group_id uuid, p_passcode text, p_member_id uuid, p_name text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  if coalesce(trim(p_name), '') = '' then
    raise exception 'name required';
  end if;
  update members set name = trim(p_name)
  where id = p_member_id and group_id = p_group_id;
end;
$$;

-- 立て替え追加（均等割り。端数は member_ids の先頭から1円ずつ配る）
create or replace function add_expense(
  p_group_id uuid, p_passcode text, p_payer_id uuid,
  p_title text, p_amount integer, p_member_ids uuid[]
)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_id uuid;
  v_n integer := array_length(p_member_ids, 1);
  v_base integer;
  v_rest integer;
  i integer;
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  if v_n is null or v_n = 0 then
    raise exception 'no members selected';
  end if;
  insert into expenses (group_id, payer_id, title, amount)
  values (p_group_id, p_payer_id, p_title, p_amount)
  returning id into v_id;
  v_base := p_amount / v_n;
  v_rest := p_amount - v_base * v_n;
  for i in 1..v_n loop
    insert into expense_shares (expense_id, member_id, share)
    values (v_id, p_member_ids[i], v_base + (case when i <= v_rest then 1 else 0 end));
  end loop;
  return v_id;
end;
$$;

-- 立て替え編集（shares を作り直す）
create or replace function update_expense(
  p_group_id uuid, p_passcode text, p_expense_id uuid, p_payer_id uuid,
  p_title text, p_amount integer, p_member_ids uuid[]
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_n integer := array_length(p_member_ids, 1);
  v_base integer;
  v_rest integer;
  i integer;
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  if v_n is null or v_n = 0 then
    raise exception 'no members selected';
  end if;
  update expenses
  set payer_id = p_payer_id, title = p_title, amount = p_amount
  where id = p_expense_id and group_id = p_group_id;
  delete from expense_shares where expense_id = p_expense_id;
  v_base := p_amount / v_n;
  v_rest := p_amount - v_base * v_n;
  for i in 1..v_n loop
    insert into expense_shares (expense_id, member_id, share)
    values (p_expense_id, p_member_ids[i], v_base + (case when i <= v_rest then 1 else 0 end));
  end loop;
end;
$$;

-- 立て替え削除
create or replace function delete_expense(p_group_id uuid, p_passcode text, p_expense_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  delete from expenses where id = p_expense_id and group_id = p_group_id;
end;
$$;

-- 精算の記録（from が to へ amount 円払った）
create or replace function add_settlement(
  p_group_id uuid, p_passcode text, p_from_id uuid, p_to_id uuid, p_amount integer
)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_id uuid;
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  insert into settlements (group_id, from_id, to_id, amount)
  values (p_group_id, p_from_id, p_to_id, p_amount)
  returning id into v_id;
  return v_id;
end;
$$;

-- 精算の削除
create or replace function delete_settlement(p_group_id uuid, p_passcode text, p_settlement_id uuid)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if not _check_pass(p_group_id, p_passcode) then
    raise exception 'invalid passcode';
  end if;
  delete from settlements where id = p_settlement_id and group_id = p_group_id;
end;
$$;

-- RPC を anon ロールから呼べるようにする（中身は合言葉で守る）
grant execute on function create_group(text, text) to anon;
grant execute on function group_state(uuid, text) to anon;
grant execute on function add_member(uuid, text, text) to anon;
grant execute on function rename_member(uuid, text, uuid, text) to anon;
grant execute on function add_expense(uuid, text, uuid, text, integer, uuid[]) to anon;
grant execute on function update_expense(uuid, text, uuid, uuid, text, integer, uuid[]) to anon;
grant execute on function delete_expense(uuid, text, uuid) to anon;
grant execute on function add_settlement(uuid, text, uuid, uuid, integer) to anon;
grant execute on function delete_settlement(uuid, text, uuid) to anon;
