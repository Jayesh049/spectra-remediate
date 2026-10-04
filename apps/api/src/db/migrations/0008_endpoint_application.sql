-- One project may run several deployables (the lab's Vulnerable and Secure twins run on one host with
-- different ports); the application is part of an endpoint's identity, not an attribute of it.
ALTER TABLE spectra.endpoints DROP CONSTRAINT IF EXISTS endpoints_tenant_id_project_id_host_method_route_template_key;
ALTER TABLE spectra.endpoints ADD CONSTRAINT endpoints_application_route_key UNIQUE (tenant_id, project_id, application_id, host, method, route_template);
