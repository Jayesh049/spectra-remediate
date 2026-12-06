/**
 * Config property map: .properties + application.yml flatten (coverage wave honesty).
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { propertiesOf } from '../src/services/scan/sast';

describe('propertiesOf config maps', () => {
  test('reads .properties key=value', () => {
    const m = propertiesOf({
      'src/main/resources/app.properties': 'server.port=8080\n# comment\nalgorithm=AES',
    });
    assert.equal(m.get('server.port'), '8080');
    assert.equal(m.get('algorithm'), 'AES');
  });

  test('flattens application.yml nested scalars', () => {
    const m = propertiesOf({
      'src/main/resources/application.yml': `
server:
  port: 8443
spring:
  datasource:
    url: jdbc:postgresql://db/app
    username: app
`,
    });
    assert.equal(m.get('server.port'), '8443');
    assert.equal(m.get('spring.datasource.url'), 'jdbc:postgresql://db/app');
    assert.equal(m.get('spring.datasource.username'), 'app');
  });

  test('application-prod.yaml is included; properties win when key already set', () => {
    const m = propertiesOf({
      'src/main/resources/application.properties': 'server.port=8080',
      'src/main/resources/application-prod.yaml': 'server:\n  port: 9090\n',
    });
    assert.equal(m.get('server.port'), '8080');
  });

  test('config/database.yml under config/ is flattened', () => {
    const m = propertiesOf({
      'config/database.yml': 'production:\n  adapter: postgresql\n  password: pg-secret\n',
    });
    assert.equal(m.get('production.password'), 'pg-secret');
  });
});
