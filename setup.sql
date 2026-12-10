-- Run in the Supabase SQL Editor once. Safe to rerun.
begin;
create schema if not exists island_private;
revoke all on schema island_private from public, anon, authenticated;
create table if not exists island_private.rooms (
 id uuid primary key default gen_random_uuid(),
 invite text not null unique,
 created_at timestamptz not null default now()
);
create table if not exists island_private.members (
 id uuid primary key default gen_random_uuid(),
 room_id uuid not null references island_private.rooms(id),
 nickname text not null check (char_length(nickname) between 1 and 24),
 session_hash text not null unique,
 created_at timestamptz not null default now()
);
create table if not exists island_private.posts (
 id uuid primary key default gen_random_uuid(),
 room_id uuid not null references island_private.rooms(id),
 member_id uuid not null references island_private.members(id),
 parent_id uuid references island_private.posts(id),
 destination text not null check (destination in ('general','phuket','bali')),
 anchor text not null check (char_length(anchor) <= 100),
 body text not null check (char_length(body) between 1 and 2000),
 link text check (link is null or (char_length(link)<=1000 and link ~* '^https?://')),
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now(),
 deleted_at timestamptz
);
alter table island_private.rooms enable row level security;
alter table island_private.members enable row level security;
alter table island_private.posts enable row level security;
revoke all on all tables in schema island_private from public, anon, authenticated;
create index if not exists island_posts_room_idx on island_private.posts(room_id,created_at);
create or replace function island_private.member_id(p_session text)
returns uuid language sql stable security definer set search_path = ''
as $$
 select id from island_private.members
 where session_hash = pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_session,'UTF8')),'hex')
 and char_length(p_session)=64
$$;
revoke all on function island_private.member_id(text) from public, anon, authenticated;
create or replace function public.island_join(p_invite text,p_nickname text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r uuid; m uuid; token text;
begin
 if p_invite is null or char_length(p_invite)<>64 then raise exception 'Invalid invitation'; end if;
 select id into r from island_private.rooms where invite=p_invite;
 if r is null then raise exception 'Invalid invitation'; end if;
 if p_nickname is null or char_length(trim(p_nickname)) not between 1 and 24 then raise exception 'Invalid nickname'; end if;
 token := replace(gen_random_uuid()::text,'-','')||replace(gen_random_uuid()::text,'-','');
 insert into island_private.members(room_id,nickname,session_hash)
 values(r,trim(p_nickname),pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(token,'UTF8')),'hex')) returning id into m;
 return jsonb_build_object('token',token,'id',m);
end $$;
create or replace function public.island_snapshot(p_session text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare m uuid; r uuid; members_json jsonb; posts_json jsonb;
begin
 m:=island_private.member_id(p_session);
 select room_id into r from island_private.members where id=m;
 if r is null then raise exception 'Invalid session'; end if;
 select coalesce(jsonb_agg(jsonb_build_object('id',id,'nickname',nickname) order by created_at),'[]'::jsonb)
 into members_json from island_private.members where room_id=r;
 select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'member_id',p.member_id,'nickname',u.nickname,'parent_id',p.parent_id,
 'destination',p.destination,'anchor',p.anchor,'body',case when p.deleted_at is null then p.body else '此留言已删除' end,
 'link',case when p.deleted_at is null then p.link else null end,'created_at',p.created_at,'deleted',p.deleted_at is not null)
 order by p.created_at),'[]'::jsonb) into posts_json
 from island_private.posts p join island_private.members u on u.id=p.member_id where p.room_id=r;
 return jsonb_build_object('me',m,'members',members_json,'posts',posts_json);
end $$;
create or replace function public.island_post(p_session text,p_destination text,p_anchor text,p_body text,p_link text default null,p_parent uuid default null)
returns uuid language plpgsql security definer set search_path = '' as $$
declare m uuid; r uuid; result_id uuid; dest text; topic text;
begin
 m:=island_private.member_id(p_session);
 select room_id into r from island_private.members where id=m;
 if r is null then raise exception 'Invalid session'; end if;
 dest:=p_destination; topic:=p_anchor;
 if p_parent is not null then
 select destination,anchor into dest,topic from island_private.posts where id=p_parent and room_id=r and parent_id is null and deleted_at is null;
 if not found then raise exception 'Invalid reply'; end if;
 end if;
 if dest is null or dest not in ('general','phuket','bali') or topic is null or char_length(topic)>100 then raise exception 'Invalid topic'; end if;
 if p_body is null or char_length(trim(p_body)) not between 1 and 2000 then raise exception 'Invalid message'; end if;
 if p_link is not null and (char_length(p_link)>1000 or p_link !~* '^https?://') then raise exception 'Invalid link'; end if;
 insert into island_private.posts(room_id,member_id,parent_id,destination,anchor,body,link)
 values(r,m,p_parent,dest,topic,trim(p_body),p_link) returning id into result_id;
 return result_id;
end $$;
create or replace function public.island_edit(p_session text,p_id uuid,p_body text,p_link text default null)
returns boolean language plpgsql security definer set search_path = '' as $$
declare m uuid;
begin
 m:=island_private.member_id(p_session);
 if m is null then raise exception 'Invalid session'; end if;
 if p_body is null or char_length(trim(p_body)) not between 1 and 2000 then raise exception 'Invalid message'; end if;
 if p_link is not null and (char_length(p_link)>1000 or p_link !~* '^https?://') then raise exception 'Invalid link'; end if;
 update island_private.posts set body=trim(p_body),link=p_link,updated_at=now() where id=p_id and member_id=m and deleted_at is null;
 return found;
end $$;
create or replace function public.island_delete(p_session text,p_id uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
declare m uuid;
begin
 m:=island_private.member_id(p_session);
 if m is null then raise exception 'Invalid session'; end if;
 update island_private.posts set body='此留言已删除',link=null,deleted_at=now() where id=p_id and member_id=m and deleted_at is null;
 return found;
end $$;
revoke all on function public.island_join(text,text), public.island_snapshot(text), public.island_post(text,text,text,text,text,uuid), public.island_edit(text,uuid,text,text), public.island_delete(text,uuid) from public, anon, authenticated;
grant execute on function public.island_join(text,text), public.island_snapshot(text), public.island_post(text,text,text,text,text,uuid), public.island_edit(text,uuid,text,text), public.island_delete(text,uuid) to anon, authenticated;
insert into island_private.rooms(invite)
select replace(gen_random_uuid()::text,'-','')||replace(gen_random_uuid()::text,'-','')
where not exists(select 1 from island_private.rooms);
commit;
-- Results: copy this private invitation URL. Never commit the result to GitHub.
select 'https://radium1416.github.io/island-escape-2027/#invite='||invite as private_invite_url
from island_private.rooms order by created_at,id limit 1;
