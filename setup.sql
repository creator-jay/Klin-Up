create table public.staff (
  user_id uuid primary key references auth.users on delete cascade,
  role text not null default 'staff' check (role in ('owner','staff'))
);
create schema if not exists private;
create function private.my_role() returns text language sql stable security definer set search_path = '' as
$$ select role from public.staff where user_id = (select auth.uid()) $$;

create table public.records (
  id uuid primary key default gen_random_uuid(),
  type text not null check (type in ('sale','expense','loss')),
  cat text not null, amount numeric not null check (amount > 0),
  method text not null check (method in ('cash','mpesa')),
  date date not null default ((now() at time zone 'Africa/Nairobi')::date),
  note text not null default ''
);
create table public.orders (
  id uuid primary key default gen_random_uuid(),
  customer text not null, phone text not null default '', items text not null default '',
  price numeric not null check (price > 0),
  status text not null default 'received' check (status in ('received','washing','ready','collected')),
  paid_method text check (paid_method in ('cash','mpesa')),
  created_at timestamptz not null default now()
);

-- a paid order becomes a sale once, and payment cannot be changed afterwards
create function private.order_paid() returns trigger language plpgsql security definer set search_path = '' as
$$ begin
  if tg_op = 'UPDATE' and old.paid_method is not null then
    if new.paid_method is distinct from old.paid_method or new.price <> old.price then
      raise exception 'Paid orders are locked';
    end if;
  elsif new.paid_method is not null then
    insert into public.records(type,cat,amount,method,note) values ('sale','Order',new.price,new.paid_method,new.customer);
  end if;
  return new;
end $$;
create trigger order_paid before insert or update on public.orders for each row execute function private.order_paid();

alter table public.staff enable row level security;
alter table public.records enable row level security;
alter table public.orders enable row level security;
create policy "see own role" on public.staff for select to authenticated using (user_id = (select auth.uid()));
create policy "staff add" on public.records for insert to authenticated with check (private.my_role() is not null);
create policy "owner reads" on public.records for select to authenticated using (private.my_role() = 'owner');
create policy "owner deletes" on public.records for delete to authenticated using (private.my_role() = 'owner');
create policy "staff read" on public.orders for select to authenticated using (private.my_role() is not null);
create policy "staff add" on public.orders for insert to authenticated with check (private.my_role() is not null);
create policy "staff update" on public.orders for update to authenticated using (private.my_role() is not null) with check (private.my_role() is not null);
create policy "owner deletes" on public.orders for delete to authenticated using (private.my_role() = 'owner');

grant usage on schema private to authenticated;
grant execute on function private.my_role() to authenticated;
revoke all on public.staff, public.records, public.orders from anon, authenticated;
grant select on public.staff to authenticated;
grant select, insert, delete on public.records to authenticated;
grant select, insert, update, delete on public.orders to authenticated;
