-- Registro: quem grava não lê, quem lê não grava, e ninguém apaga o histórico.
revoke all on schema public from public;
revoke all on schema mcp_log from public;
revoke all on all tables in schema mcp_log from public;

grant usage on schema mcp_log to atend_registro, atend_relatorio, atend_auth;
grant insert on mcp_log.consultas to atend_registro;
-- Contador do limite de perguntas: quem registra também conta (e apaga o que venceu).
grant select, insert, delete on mcp_log.limite_perguntas to atend_registro;

grant select on mcp_log.consultas, mcp_log.seguranca to atend_relatorio;
-- Eventos do login: quem confere o login lê e grava, sem UPDATE nem DELETE.
grant select, insert on mcp_log.seguranca to atend_auth;
