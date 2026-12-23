-- PropInd Commercial (NilamHub Pan-India) — Supabase Schema v2 (Production-Ready)
-- Features:
--   1. Public Blind-Teaser tables (zero seller/buyer phone, email, or survey columns)
--   2. Private Vault & Admin Inbox strictly readable/editable ONLY by Vignesh R (Admin Auth)
--   3. Server-side Anti-Bypass Contact Blocker inside atomic SECURITY DEFINER RPCs
--   4. Publicly readable desk_settings table (Vignesh R's exclusive contact card synced to all devices)
--   5. Auto-generated non-colliding IDs (PROP-1015+, REQ-2007+, MSG-3001+)
--
-- IMPORTANT SETUP STEPS:
--   1. Create ONE Admin user in Supabase Dashboard -> Authentication -> Users (e.g. your email + strong password).
--   2. In Authentication -> Settings / Sign In Providers, turn OFF "Allow new users to sign up" so nobody else can register.
--   3. Replace 'YOUR_ADMIN_EMAIL_HERE' below with that exact Admin login email.
--   4. Paste and run this entire script in Supabase -> SQL Editor.

create extension if not exists pgcrypto;

-- Sequences for clean reference IDs (no collisions under concurrent users)
create sequence if not exists public.prop_seq start 1015;
create sequence if not exists public.req_seq start 2007;
create sequence if not exists public.msg_seq start 3001;

-- Helper 1: Strictly verify authenticated exclusive Admin (Vignesh R)
create or replace function public.is_propind_admin()
returns boolean
language sql
stable
set search_path = public, pg_temp
as $$
  select
    coalesce(auth.role(), '') = 'authenticated'
    and lower(coalesce(auth.jwt() ->> 'email', '')) = lower('vigneshramesh1509@gmail.com');
$$;

-- Helper 2: Server-side Anti-Bypass Contact Blocker (PostgreSQL POSIX regex uses \y for word boundary)
create or replace function public.has_contact_leak(p_text text)
returns boolean
language plpgsql
immutable
set search_path = public, pg_temp
as $$
begin
  if p_text is null or length(trim(p_text)) = 0 then
    return false;
  end if;

  if p_text ~ '(\+?[0-9][[:space:].-]*){7,14}[0-9]' then
    return true;
  end if;
  if p_text ~* '[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}' then
    return true;
  end if;
  if p_text ~* '(https?://|www\.|wa\.me|t\.me|bit\.ly|instagram\.com|linkedin\.com|[a-z0-9\-]+\.(com|in|org|net|co\.in)\y)' then
    return true;
  end if;
  if p_text ~ '(^|[[:space:]])@[A-Za-z0-9_]{3,}' then
    return true;
  end if;
  if p_text ~* '\y(call[[:space:]]*me|ping[[:space:]]*me|dm[[:space:]]*me|text[[:space:]]*me|whatsapp|whats[[:space:]]*app|telegram|my[[:space:]]*number|direct[[:space:]]*contact|direct[[:space:]]*deal|phone[[:space:]]*no|mobile[[:space:]]*no|cell[[:space:]]*no|en[[:space:]]*number|call[[:space:]]*pannu)\y' then
    return true;
  end if;

  return false;
end;
$$;

-- Table 1: Public Blind-Teaser Properties (NO owner phone, email, or survey number columns!)
create table if not exists public.properties_public (
  id text primary key,
  status text not null default 'pending' check (status in ('pending', 'live', 'archived')),
  is_sample boolean not null default false,
  title text not null,
  type text not null,
  city text not null,
  state text not null,
  corridor text not null,
  purpose text not null check (purpose in ('Buy', 'Sell', 'Lease', 'JD / JV')),
  price_cr numeric not null check (price_cr > 0),
  area text not null,
  specs text[] not null default '{}',
  description text not null,
  docs_summary text not null default 'Pending Mediator Verification',
  created_at timestamptz not null default now()
);

-- Table 2: Public Anonymous Buyer Requirements (NO buyer phone/email columns!)
create table if not exists public.requirements_public (
  id text primary key,
  status text not null default 'pending' check (status in ('pending', 'live', 'archived')),
  is_sample boolean not null default false,
  title text not null,
  city text not null,
  type text not null,
  purpose text not null check (purpose in ('Buy', 'Sell', 'Lease', 'JD / JV')),
  budget_cr numeric not null check (budget_cr > 0),
  area text not null,
  notes text not null,
  created_at timestamptz not null default now()
);

-- Table 3: Private Vault (Owner & Buyer contacts — STRICTLY Admin Read/Write Only)
create table if not exists public.private_vault (
  ref_id text primary key,
  kind text not null check (kind in ('Property Owner', 'Buyer Requirement')),
  contact_name text not null,
  phone text not null,
  email text,
  exact_address_or_survey text,
  created_at timestamptz not null default now()
);

-- Table 4: Exclusive Admin Inbox (Messages routed only to Vignesh R)
create table if not exists public.admin_inbox (
  id uuid primary key default gen_random_uuid(),
  ticket text unique not null,
  ref_id text not null default 'GENERAL',
  inquiry_type text not null,
  sender_name text not null,
  sender_role text not null,
  phone text not null,
  email text,
  message text not null,
  status text not null default 'New' check (status in ('New', 'Contacted', 'Site Visit', 'Closed')),
  created_at timestamptz not null default now()
);

-- Table 5: Public Desk Settings (Exclusive mediator public contact card — single row id=1)
create table if not exists public.desk_settings (
  id int primary key check (id = 1),
  mediator_name text not null default 'Vignesh R',
  phone text not null default '',
  whatsapp text not null default '',
  email text not null default '',
  base_city text not null default 'Chennai / Tiruvallur • Pan-India Desk',
  updated_at timestamptz not null default now()
);

insert into public.desk_settings (id, mediator_name, phone, whatsapp, email, base_city)
values (1, 'Vignesh R', '', '', '', 'Chennai / Tiruvallur • Pan-India Desk')
on conflict (id) do nothing;

-- Enable Row Level Security (RLS) on ALL tables
alter table public.properties_public enable row level security;
alter table public.requirements_public enable row level security;
alter table public.private_vault enable row level security;
alter table public.admin_inbox enable row level security;
alter table public.desk_settings enable row level security;

-- Drop old policies safely if re-running over v1 schema
drop policy if exists "public_read_live_properties" on public.properties_public;
drop policy if exists "public_submit_pending_property" on public.properties_public;
drop policy if exists "admin_all_properties" on public.properties_public;

drop policy if exists "public_read_live_requirements" on public.requirements_public;
drop policy if exists "public_submit_pending_requirement" on public.requirements_public;
drop policy if exists "admin_all_requirements" on public.requirements_public;

drop policy if exists "public_insert_vault" on public.private_vault;
drop policy if exists "admin_all_vault" on public.private_vault;

drop policy if exists "public_insert_inbox" on public.admin_inbox;
drop policy if exists "admin_all_inbox" on public.admin_inbox;

drop policy if exists "public_read_desk_settings" on public.desk_settings;
drop policy if exists "admin_all_desk_settings" on public.desk_settings;

-- Properties Public: Public reads ONLY 'live'. All writes via RPC or Admin.
create policy "public_read_live_properties" on public.properties_public
  for select using (status = 'live');

create policy "admin_all_properties" on public.properties_public
  for all using (public.is_propind_admin()) with check (public.is_propind_admin());

-- Requirements Public: Public reads ONLY 'live'. All writes via RPC or Admin.
create policy "public_read_live_requirements" on public.requirements_public
  for select using (status = 'live');

create policy "admin_all_requirements" on public.requirements_public
  for all using (public.is_propind_admin()) with check (public.is_propind_admin());

-- Private Vault: Strictly Admin ONLY (public writes ONLY through validated RPC below).
create policy "admin_all_vault" on public.private_vault
  for all using (public.is_propind_admin()) with check (public.is_propind_admin());

-- Admin Inbox: Strictly Admin ONLY (public submits ONLY through validated RPC below).
create policy "admin_all_inbox" on public.admin_inbox
  for all using (public.is_propind_admin()) with check (public.is_propind_admin());

-- Desk Settings: Anyone can read Vignesh R's public contact card; ONLY Admin can edit.
create policy "public_read_desk_settings" on public.desk_settings
  for select using (true);

create policy "admin_all_desk_settings" on public.desk_settings
  for all using (public.is_propind_admin()) with check (public.is_propind_admin());

-- RPC 1: Atomic Blind Property Submission (Server-side anti-bypass + Vault split)
create or replace function public.submit_blind_property(
  p_title text,
  p_type text,
  p_city text,
  p_state text,
  p_corridor text,
  p_purpose text,
  p_price_cr numeric,
  p_area text,
  p_specs text[],
  p_desc text,
  p_owner_name text,
  p_owner_phone text,
  p_owner_email text default '',
  p_owner_addr text default ''
)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_id text;
  v_specs_text text;
begin
  if length(trim(coalesce(p_title, ''))) < 5 or length(trim(coalesce(p_city, ''))) < 2
     or length(trim(coalesce(p_owner_name, ''))) < 2 or length(trim(coalesce(p_owner_phone, ''))) < 6 then
    raise exception 'Please fill all required fields accurately.';
  end if;
  if p_purpose not in ('Buy', 'Sell', 'Lease', 'JD / JV') or coalesce(p_price_cr, 0) <= 0 then
    raise exception 'Invalid purpose or indicative price.';
  end if;
  if length(p_title) > 180 or length(coalesce(p_desc, '')) > 2500 then
    raise exception 'Text length exceeds limit.';
  end if;

  v_specs_text := array_to_string(coalesce(p_specs, '{}'::text[]), ' ');
  if public.has_contact_leak(p_title)
     or public.has_contact_leak(p_city)
     or public.has_contact_leak(p_state)
     or public.has_contact_leak(p_corridor)
     or public.has_contact_leak(p_area)
     or public.has_contact_leak(v_specs_text)
     or public.has_contact_leak(p_desc) then
    raise exception 'Blocked by Anti-Bypass Firewall: Remove phone numbers, emails, links, or contact requests from public fields.';
  end if;

  v_id := 'PROP-' || nextval('public.prop_seq')::text;

  insert into public.properties_public (
    id, status, is_sample, title, type, city, state, corridor, purpose,
    price_cr, area, specs, description, docs_summary
  ) values (
    v_id, 'pending', false, trim(p_title), trim(p_type), trim(p_city), trim(p_state),
    trim(p_corridor), p_purpose, p_price_cr, trim(p_area),
    coalesce(p_specs, '{}'::text[]), trim(p_desc), 'Pending Mediator Verification'
  );

  insert into public.private_vault (
    ref_id, kind, contact_name, phone, email, exact_address_or_survey
  ) values (
    v_id, 'Property Owner', trim(p_owner_name), trim(p_owner_phone),
    nullif(trim(coalesce(p_owner_email, '')), ''),
    nullif(trim(coalesce(p_owner_addr, '')), '')
  );

  return v_id;
end;
$$;

-- RPC 2: Atomic Anonymous Buyer Requirement Submission
create or replace function public.submit_blind_requirement(
  p_title text,
  p_city text,
  p_type text,
  p_purpose text,
  p_budget_cr numeric,
  p_area text,
  p_notes text,
  p_buyer_name text,
  p_buyer_phone text,
  p_buyer_email text default ''
)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_id text;
begin
  if length(trim(coalesce(p_title, ''))) < 5 or length(trim(coalesce(p_city, ''))) < 2
     or length(trim(coalesce(p_buyer_name, ''))) < 2 or length(trim(coalesce(p_buyer_phone, ''))) < 6 then
    raise exception 'Please fill all required fields accurately.';
  end if;
  if p_purpose not in ('Buy', 'Sell', 'Lease', 'JD / JV') or coalesce(p_budget_cr, 0) <= 0 then
    raise exception 'Invalid purpose or budget.';
  end if;
  if length(p_title) > 180 or length(coalesce(p_notes, '')) > 2500 then
    raise exception 'Text length exceeds limit.';
  end if;

  if public.has_contact_leak(p_title)
     or public.has_contact_leak(p_city)
     or public.has_contact_leak(p_area)
     or public.has_contact_leak(p_notes) then
    raise exception 'Blocked by Anti-Bypass Firewall: Remove phone numbers, emails, links, or contact requests from public fields.';
  end if;

  v_id := 'REQ-' || nextval('public.req_seq')::text;

  insert into public.requirements_public (
    id, status, is_sample, title, city, type, purpose, budget_cr, area, notes
  ) values (
    v_id, 'pending', false, trim(p_title), trim(p_city), trim(p_type),
    p_purpose, p_budget_cr, trim(p_area), trim(p_notes)
  );

  insert into public.private_vault (
    ref_id, kind, contact_name, phone, email, exact_address_or_survey
  ) values (
    v_id, 'Buyer Requirement', trim(p_buyer_name), trim(p_buyer_phone),
    nullif(trim(coalesce(p_buyer_email, '')), ''), null
  );

  return v_id;
end;
$$;

-- RPC 3: Exclusive Desk Inquiry Submission (Routes ONLY to Vignesh R Admin Inbox)
create or replace function public.submit_desk_inquiry(
  p_ref_id text,
  p_type text,
  p_name text,
  p_role text,
  p_phone text,
  p_email text default '',
  p_message text default ''
)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_ticket text;
begin
  if length(trim(coalesce(p_name, ''))) < 2 or length(trim(coalesce(p_phone, ''))) < 6
     or length(trim(coalesce(p_message, ''))) < 3 then
    raise exception 'Please enter your name, phone number, and message.';
  end if;
  if length(p_message) > 3000 then
    raise exception 'Message is too long (max 3000 characters).';
  end if;

  v_ticket := 'MSG-' || nextval('public.msg_seq')::text;

  insert into public.admin_inbox (
    ticket, ref_id, inquiry_type, sender_name, sender_role, phone, email, message, status
  ) values (
    v_ticket,
    coalesce(nullif(trim(p_ref_id), ''), 'GENERAL'),
    coalesce(nullif(trim(p_type), ''), 'Desk Inquiry'),
    trim(p_name),
    coalesce(nullif(trim(p_role), ''), 'Corporate Buyer / Investor'),
    trim(p_phone),
    nullif(trim(coalesce(p_email, '')), ''),
    trim(p_message),
    'New'
  );

  return v_ticket;
end;
$$;

-- Restrict RPC permissions cleanly
revoke all on function public.submit_blind_property(text,text,text,text,text,text,numeric,text,text[],text,text,text,text,text) from public;
revoke all on function public.submit_blind_requirement(text,text,text,text,numeric,text,text,text,text,text) from public;
revoke all on function public.submit_desk_inquiry(text,text,text,text,text,text,text) from public;

grant execute on function public.submit_blind_property(text,text,text,text,text,text,numeric,text,text[],text,text,text,text,text) to anon, authenticated;
grant execute on function public.submit_blind_requirement(text,text,text,text,numeric,text,text,text,text,text) to anon, authenticated;
grant execute on function public.submit_desk_inquiry(text,text,text,text,text,text,text) to anon, authenticated;

-- Upgrade helper if re-running over v1 tables created without is_sample column
alter table public.properties_public add column if not exists is_sample boolean not null default false;
alter table public.requirements_public add column if not exists is_sample boolean not null default false;
-- Safe upgrade for existing PropInd Supabase DB to allow 'Sell' purpose:
do $$
declare
  c record;
begin
  for c in
    select conname, conrelid::regclass as tbl
    from pg_constraint
    where conrelid in ('public.properties_public'::regclass, 'public.requirements_public'::regclass)
      and contype = 'c'
      and pg_get_constraintdef(oid) ilike '%purpose%'
  loop
    execute format('alter table %s drop constraint if exists %I', c.tbl, c.conname);
  end loop;
end $$;

alter table public.properties_public
  add constraint properties_public_purpose_check check (purpose in ('Buy', 'Sell', 'Lease', 'JD / JV'));

alter table public.requirements_public
  add constraint requirements_public_purpose_check check (purpose in ('Buy', 'Sell', 'Lease', 'JD / JV'));
