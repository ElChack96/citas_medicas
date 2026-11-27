-- SISTEMA DE CITAS MÉDICAS - SUPABASE / POSTGRESQL
-- Ejecuta TODO este archivo en Supabase > SQL Editor > New query.
-- Horarios de 30 minutos. La restricción UNIQUE evita doble reserva del mismo médico,
-- fecha y hora incluso si dos pacientes intentan reservar simultáneamente.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role text not null default 'patient' check (role in ('patient','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.services (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.doctors (
  id uuid primary key default gen_random_uuid(),
  full_name text not null,
  service_id uuid not null references public.services(id),
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.appointments (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles(id),
  doctor_id uuid not null references public.doctors(id),
  service_id uuid not null references public.services(id),
  appointment_date date not null,
  start_time time not null,
  reason text,
  status text not null default 'confirmed' check (status in ('confirmed','cancelled','completed')),
  created_at timestamptz not null default now(),
  constraint appointment_future_date check (appointment_date >= current_date),
  constraint appointment_half_hour check (extract(minute from start_time) in (0,30))
);

create unique index if not exists appointment_slot_unique_active\n  on public.appointments(doctor_id, appointment_date, start_time)\n  where status <> 'cancelled';\n\ncreate index if not exists appointments_patient_idx on public.appointments(patient_id, appointment_date);
create index if not exists appointments_doctor_date_idx on public.appointments(doctor_id, appointment_date);

-- Crear automáticamente un perfil de paciente al registrarse.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, role)
  values (new.id, coalesce(new.raw_user_meta_data ->> 'full_name', 'Paciente'), 'patient');
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

-- Función para verificar el rol administrador sin permitir que el usuario se lo asigne.
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'admin'
  );
$$;

-- Reservar una cita de forma atómica.
create or replace function public.book_appointment(
  p_doctor_id uuid,
  p_service_id uuid,
  p_date date,
  p_start_time time,
  p_reason text default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Debes iniciar sesión para reservar una cita.';
  end if;
  if p_date < current_date then
    raise exception 'No puedes reservar una fecha pasada.';
  end if;
  if extract(minute from p_start_time) not in (0,30) then
    raise exception 'El horario debe iniciar en una hora o media hora.';
  end if;
  if not exists (
    select 1 from public.doctors d
    where d.id = p_doctor_id and d.service_id = p_service_id and d.active = true
  ) then
    raise exception 'El médico no corresponde a la especialidad seleccionada o no está activo.';
  end if;
  insert into public.appointments(patient_id,doctor_id,service_id,appointment_date,start_time,reason)
  values(auth.uid(),p_doctor_id,p_service_id,p_date,p_start_time,left(coalesce(p_reason,''),500))
  returning id into new_id;
  return new_id;
exception when unique_violation then
  raise exception 'Ese horario acaba de ser reservado. Selecciona otro horario.';
end;
$$;

-- Un paciente solo puede cancelar sus propias citas confirmadas.
create or replace function public.cancel_my_appointment(p_appointment_id uuid)
returns void language plpgsql security definer set search_path = ''
as $$
begin
  update public.appointments
  set status = 'cancelled'
  where id = p_appointment_id
    and patient_id = auth.uid()
    and status = 'confirmed';
  if not found then
    raise exception 'No se encontró una cita cancelable para tu usuario.';
  end if;
end;
$$;

-- Activar Row Level Security en todas las tablas.
alter table public.profiles enable row level security;
alter table public.services enable row level security;
alter table public.doctors enable row level security;
alter table public.appointments enable row level security;

-- Perfiles: el usuario ve su perfil; el administrador puede ver todos.
drop policy if exists "profiles_select_own_or_admin" on public.profiles;
create policy "profiles_select_own_or_admin" on public.profiles
for select to authenticated using (id = (select auth.uid()) or public.is_admin());

-- Catálogo visible para usuarios autenticados; solo admin modifica.
drop policy if exists "services_read_authenticated" on public.services;
create policy "services_read_authenticated" on public.services
for select to authenticated using (true);
drop policy if exists "services_admin_insert" on public.services;
create policy "services_admin_insert" on public.services
for insert to authenticated with check (public.is_admin());
drop policy if exists "services_admin_update" on public.services;
create policy "services_admin_update" on public.services
for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "doctors_read_authenticated" on public.doctors;
create policy "doctors_read_authenticated" on public.doctors
for select to authenticated using (true);
drop policy if exists "doctors_admin_insert" on public.doctors;
create policy "doctors_admin_insert" on public.doctors
for insert to authenticated with check (public.is_admin());
drop policy if exists "doctors_admin_update" on public.doctors;
create policy "doctors_admin_update" on public.doctors
for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- Paciente consulta sus citas; administrador consulta todas.
drop policy if exists "appointments_read_own_or_admin" on public.appointments;
create policy "appointments_read_own_or_admin" on public.appointments
for select to authenticated using (patient_id = (select auth.uid()) or public.is_admin());
drop policy if exists "appointments_admin_update" on public.appointments;
create policy "appointments_admin_update" on public.appointments
for update to authenticated using (public.is_admin()) with check (public.is_admin());

-- No se concede INSERT/UPDATE directo a pacientes: deben usar las funciones RPC.
revoke insert, update, delete on public.appointments from anon, authenticated;
grant select on public.profiles, public.services, public.doctors, public.appointments to authenticated;
grant insert, update on public.services, public.doctors to authenticated;\ngrant update on public.appointments to authenticated; -- RLS limita esta operación al administrador.
grant execute on function public.book_appointment(uuid,uuid,date,time,text) to authenticated;
grant execute on function public.cancel_my_appointment(uuid) to authenticated;
grant execute on function public.is_admin() to authenticated;

-- Datos de demostración. Se insertan solo si no existen.
insert into public.services(name,description) values
('Medicina general','Atención médica integral y preventiva.'),
('Pediatría','Atención de niñas, niños y adolescentes.'),
('Cardiología','Evaluación y cuidado del corazón.')
on conflict(name) do nothing;

insert into public.doctors(full_name,service_id)
select v.full_name,s.id
from (values
  ('Dra. Ana Pérez','Medicina general'),
  ('Dr. Luis Ramírez','Medicina general'),
  ('Dra. Carla Torres','Pediatría'),
  ('Dr. Miguel Rojas','Cardiología')
) as v(full_name,service_name)
join public.services s on s.name=v.service_name
where not exists (
  select 1 from public.doctors d where d.full_name=v.full_name and d.service_id=s.id
);

-- DESPUÉS de registrarte en la web, promueve tu usuario a administrador:
-- Sustituye el correo y ejecuta este bloque por separado en SQL Editor.
-- update public.profiles
-- set role = 'admin'
-- where id = (select id from auth.users where email = 'tu-correo@ejemplo.com');
