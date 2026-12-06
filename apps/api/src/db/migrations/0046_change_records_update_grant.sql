-- Allow SEAL ledger status transitions (planned → applied → reverted).
GRANT UPDATE ON spectra.change_records TO aise_app;