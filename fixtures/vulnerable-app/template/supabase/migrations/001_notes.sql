create table public.notes (
  id bigint generated always as identity primary key,
  owner uuid not null,
  body text
);
