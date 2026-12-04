-- SPDX-License-Identifier: Apache-2.0
-- Up Migration
-- Ruling #152: the vector dimension is stored next to the model ID. A projection is ready for one model ID; the dimension is what that model produced
-- (read from its first response, for an external provider), and a query vector of another size means the provider changed under the same ID, so search
-- is unavailable until a rebuild instead of failing inside the vector comparison. NULL when the projection holds no row.
alter table search.state add column dimension int check (dimension >= 1);

-- Down Migration
alter table search.state drop column dimension;
