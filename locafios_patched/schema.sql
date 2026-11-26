
-- LocaFios | PostgreSQL 16+ | Google Cloud SQL
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;
CREATE SCHEMA IF NOT EXISTS locafios;
SET search_path TO locafios, public;

CREATE TABLE IF NOT EXISTS tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  legal_name text NOT NULL,
  trade_name text NOT NULL DEFAULT 'LocaFios',
  cnpj char(14) UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  employee_legacy_id bigint,
  full_name text NOT NULL,
  username citext UNIQUE,
  email citext,
  password_hash text NOT NULL,
  role text NOT NULL CHECK (role IN ('Administrador','Vendedor','Equipe')),
  permissions jsonb NOT NULL DEFAULT '{}'::jsonb,
  active boolean NOT NULL DEFAULT true,
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, employee_legacy_id)
);

CREATE TABLE IF NOT EXISTS clients (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  name text NOT NULL,
  doc_number text,
  phone text,
  email citext,
  is_host boolean NOT NULL DEFAULT false,
  discount_pct numeric(7,3) NOT NULL DEFAULT 0,
  discount_val numeric(14,2) NOT NULL DEFAULT 0,
  credit_balance numeric(14,2) NOT NULL DEFAULT 0,
  notes text,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, legacy_id)
);
CREATE INDEX IF NOT EXISTS clients_tenant_name_idx ON clients(tenant_id, lower(name));
CREATE INDEX IF NOT EXISTS clients_doc_idx ON clients(tenant_id, doc_number);

CREATE TABLE IF NOT EXISTS client_addresses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  cep text, street text, number text, complement text, neighborhood text,
  city text, notes text,
  -- Nunca armazenar senhas de portaria/Wi-Fi em texto claro.
  secrets_ciphertext bytea,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS legacy_address_secrets (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_client_id bigint NOT NULL,
  address_index integer NOT NULL,
  secrets_ciphertext bytea NOT NULL,
  secrets_iv bytea NOT NULL,
  secrets_auth_tag bytea NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, legacy_client_id, address_index)
);

CREATE TABLE IF NOT EXISTS client_documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  object_name text NOT NULL,
  original_name text NOT NULL,
  content_type text,
  size_bytes bigint,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  name text NOT NULL,
  category text,
  size_label text,
  color text,
  photo_url text,
  rental_price numeric(14,2) NOT NULL DEFAULT 0,
  replacement_price numeric(14,2) NOT NULL DEFAULT 0,
  qty_ready integer NOT NULL DEFAULT 0 CHECK(qty_ready >= 0),
  qty_rented integer NOT NULL DEFAULT 0 CHECK(qty_rented >= 0),
  qty_dirty integer NOT NULL DEFAULT 0 CHECK(qty_dirty >= 0),
  qty_laundry integer NOT NULL DEFAULT 0 CHECK(qty_laundry >= 0),
  qty_damaged integer NOT NULL DEFAULT 0 CHECK(qty_damaged >= 0),
  is_laundry_supply boolean NOT NULL DEFAULT false,
  laundry_unit text DEFAULT 'Un',
  ncm varchar(8),
  fiscal_unit varchar(6) NOT NULL DEFAULT 'UN',
  supplier_code text,
  fiscal_description text,
  gtin text,
  cest varchar(7),
  origin_code varchar(1),
  purchase_cost numeric(14,4) NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT true,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, legacy_id)
);
ALTER TABLE products ADD COLUMN IF NOT EXISTS ncm varchar(8);
ALTER TABLE products ADD COLUMN IF NOT EXISTS fiscal_unit varchar(6) NOT NULL DEFAULT 'UN';
ALTER TABLE products ADD COLUMN IF NOT EXISTS supplier_code text;
ALTER TABLE products ADD COLUMN IF NOT EXISTS fiscal_description text;
ALTER TABLE products ADD COLUMN IF NOT EXISTS gtin text;
ALTER TABLE products ADD COLUMN IF NOT EXISTS cest varchar(7);
ALTER TABLE products ADD COLUMN IF NOT EXISTS origin_code varchar(1);
ALTER TABLE products ADD COLUMN IF NOT EXISTS purchase_cost numeric(14,4) NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS products_tenant_gtin_idx ON products(tenant_id,gtin) WHERE gtin IS NOT NULL;
CREATE INDEX IF NOT EXISTS products_tenant_name_idx ON products(tenant_id, lower(name));

CREATE TABLE IF NOT EXISTS orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  order_number text NOT NULL,
  client_id uuid REFERENCES clients(id),
  status text NOT NULL DEFAULT 'aberto',
  confirmed boolean NOT NULL DEFAULT false,
  delivery_date date,
  delivery_time time,
  return_date date,
  return_time time,
  delivery_method text,
  return_method text,
  total_amount numeric(14,2) NOT NULL DEFAULT 0,
  payment_status text,
  delivery_address jsonb NOT NULL DEFAULT '{}'::jsonb,
  logistics jsonb NOT NULL DEFAULT '{}'::jsonb,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, legacy_id),
  UNIQUE (tenant_id, order_number)
);
CREATE INDEX IF NOT EXISTS orders_dates_idx ON orders(tenant_id, delivery_date, return_date);

CREATE TABLE IF NOT EXISTS order_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  order_id uuid NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id uuid REFERENCES products(id),
  product_name_snapshot text NOT NULL,
  quantity integer NOT NULL CHECK(quantity > 0),
  unit_price numeric(14,2) NOT NULL,
  replacement_price numeric(14,2) NOT NULL DEFAULT 0,
  period_data jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS order_items_order_idx ON order_items(order_id);

CREATE TABLE IF NOT EXISTS payments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  order_id uuid REFERENCES orders(id),
  client_id uuid REFERENCES clients(id),
  amount numeric(14,2) NOT NULL CHECK(amount >= 0),
  method text,
  status text NOT NULL DEFAULT 'pendente',
  paid_at timestamptz,
  external_reference text,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS inventory_movements (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  product_id uuid NOT NULL REFERENCES products(id),
  order_id uuid REFERENCES orders(id),
  movement_type text NOT NULL,
  quantity integer NOT NULL CHECK(quantity <> 0),
  reason text,
  actor_user_id uuid REFERENCES app_users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS vehicles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  model text NOT NULL,
  color text,
  plate text,
  info text,
  active boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, legacy_id),
  UNIQUE (tenant_id, plate)
);
CREATE TABLE IF NOT EXISTS delivery_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  order_id uuid REFERENCES orders(id),
  vehicle_id uuid REFERENCES vehicles(id),
  assigned_user_id uuid REFERENCES app_users(id),
  job_type text NOT NULL CHECK(job_type IN ('entrega','retirada')),
  scheduled_at timestamptz,
  completed_at timestamptz,
  status text NOT NULL DEFAULT 'pendente',
  route_data jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS laundry_batches (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'aberto',
  sent_at timestamptz,
  returned_at timestamptz,
  supplier text,
  notes text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS laundry_batch_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  batch_id uuid NOT NULL REFERENCES laundry_batches(id) ON DELETE CASCADE,
  product_id uuid NOT NULL REFERENCES products(id),
  quantity integer NOT NULL CHECK(quantity > 0)
);

CREATE TABLE IF NOT EXISTS tasks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  assigned_user_id uuid REFERENCES app_users(id),
  description text NOT NULL,
  due_at timestamptz,
  completed boolean NOT NULL DEFAULT false,
  completed_at timestamptz,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, legacy_id)
);

CREATE TABLE IF NOT EXISTS finance_entries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  entry_date date NOT NULL,
  description text NOT NULL,
  entry_type text NOT NULL,
  amount numeric(14,2) NOT NULL CHECK(amount >= 0),
  vehicle_id uuid REFERENCES vehicles(id),
  receipt_object_name text,
  extra jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, legacy_id)
);
CREATE INDEX IF NOT EXISTS finance_date_idx ON finance_entries(tenant_id, entry_date);

CREATE TABLE IF NOT EXISTS offers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  legacy_id bigint,
  title text NOT NULL,
  offer_data jsonb NOT NULL DEFAULT '{}'::jsonb,
  active boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, legacy_id)
);
CREATE TABLE IF NOT EXISTS public_comments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  author_name text NOT NULL,
  rating smallint CHECK(rating BETWEEN 1 AND 5),
  comment text NOT NULL,
  approved boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email citext NOT NULL,
  name text NOT NULL,
  cpf text,
  phone text,
  addresses jsonb NOT NULL DEFAULT '[]'::jsonb,
  password_hash text NOT NULL,
  client_id uuid REFERENCES clients(id),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, email)
);
CREATE TABLE IF NOT EXISTS public_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  public_account_id uuid REFERENCES public_accounts(id),
  request_data jsonb NOT NULL,
  status text NOT NULL DEFAULT 'Pendente',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS nfse_documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  order_id uuid REFERENCES orders(id),
  environment text NOT NULL CHECK(environment IN ('test','prod')),
  status text NOT NULL,
  number text,
  access_key text,
  protocol text,
  xml_dps text,
  xml_nfse text,
  response_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  issued_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nfse_order_idx ON nfse_documents(tenant_id, order_id);

CREATE TABLE IF NOT EXISTS integration_settings (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  nfse_environment text NOT NULL DEFAULT 'test' CHECK(nfse_environment IN ('test','prod')),
  provider_cnpj char(14),
  municipal_registration text,
  service_code text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
-- PFX e senha devem ser cifrados no backend com chave guardada no Secret Manager.
CREATE TABLE IF NOT EXISTS integration_certificates (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  pfx_ciphertext bytea NOT NULL,
  pfx_iv bytea NOT NULL,
  pfx_auth_tag bytea NOT NULL,
  password_ciphertext bytea NOT NULL,
  password_iv bytea NOT NULL,
  password_auth_tag bytea NOT NULL,
  original_filename text,
  expires_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS purchase_invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  file_name text NOT NULL,
  mime_type text NOT NULL,
  file_data bytea NOT NULL,
  file_sha256 char(64) NOT NULL,
  access_key varchar(44),
  issuer_cnpj varchar(14),
  issuer_name text,
  issue_date date,
  invoice_number text,
  total_amount numeric(14,2),
  notes text,
  status text NOT NULL DEFAULT 'anexada',
  parsed_items jsonb NOT NULL DEFAULT '[]'::jsonb,
  imported_item_indices integer[] NOT NULL DEFAULT ARRAY[]::integer[],
  imported_product_count integer NOT NULL DEFAULT 0,
  imported_at timestamptz,
  created_by uuid REFERENCES app_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id,file_sha256)
);
ALTER TABLE purchase_invoices ADD COLUMN IF NOT EXISTS imported_item_indices integer[] NOT NULL DEFAULT ARRAY[]::integer[];
ALTER TABLE purchase_invoices ADD COLUMN IF NOT EXISTS imported_product_count integer NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS purchase_invoices_tenant_date_idx ON purchase_invoices(tenant_id,issue_date DESC);
CREATE UNIQUE INDEX IF NOT EXISTS purchase_invoices_access_key_unique_idx ON purchase_invoices(tenant_id,access_key) WHERE access_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS purchase_invoice_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  invoice_id uuid NOT NULL REFERENCES purchase_invoices(id) ON DELETE CASCADE,
  supplier_code text,
  gtin text,
  description text NOT NULL,
  ncm varchar(8),
  cfop varchar(4),
  commercial_unit varchar(6),
  quantity numeric(14,4),
  unit_price numeric(14,4),
  total_price numeric(14,2),
  line_number integer,
  imported boolean NOT NULL DEFAULT false,
  imported_product_legacy_id bigint,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS purchase_invoice_items_invoice_idx ON purchase_invoice_items(tenant_id,invoice_id);
ALTER TABLE purchase_invoice_items ADD COLUMN IF NOT EXISTS gtin text;
ALTER TABLE purchase_invoice_items ADD COLUMN IF NOT EXISTS line_number integer;
ALTER TABLE purchase_invoice_items ADD COLUMN IF NOT EXISTS imported boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS purchase_invoice_items_line_unique_idx ON purchase_invoice_items(invoice_id,line_number) WHERE line_number IS NOT NULL;

CREATE TABLE IF NOT EXISTS audit_logs (
  id bigserial PRIMARY KEY,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  actor_user_id uuid REFERENCES app_users(id) ON DELETE SET NULL,
  action text NOT NULL,
  entity_type text,
  entity_id text,
  ip inet,
  user_agent text,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_tenant_created_idx ON audit_logs(tenant_id, created_at DESC);

-- Snapshot de compatibilidade: mantém os objetos aninhados do HTML legado durante a migração
-- gradual para as tabelas normalizadas acima.
CREATE TABLE IF NOT EXISTS app_state (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  app jsonb DEFAULT NULL,
  public_portal jsonb NOT NULL DEFAULT '{}'::jsonb,
  revision bigint NOT NULL DEFAULT 1,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Sessões persistentes do express-session/connect-pg-simple
CREATE TABLE IF NOT EXISTS user_sessions (
  sid varchar PRIMARY KEY,
  sess jsonb NOT NULL,
  expire timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS user_sessions_expire_idx ON user_sessions(expire);

-- Tipos citext são usados nos campos username/email.
