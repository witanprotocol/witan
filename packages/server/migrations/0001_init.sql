-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
create extension if not exists vector;
create extension if not exists pgcrypto;

-- Down Migration
drop extension if exists pgcrypto;
drop extension if exists vector;
