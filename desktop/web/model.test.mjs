import test from 'node:test';
import assert from 'node:assert/strict';
import {count,serverEndpoint,timestamp,utcNs,utcText,virtualRange,bytes,overlaps,packetRefs,shortValue,productFields} from './model.mjs';
test('u64 display does not round',()=>assert.equal(count('18446744073709551615'),'18,446,744,073,709,551,615'));
test('nanosecond identity preserved',()=>assert.equal(timestamp('1700000000123456789'),'1700000000.123456789 s Unix'));
test('negative fractional timestamp preserved',()=>assert.equal(timestamp('-1'),'-0.000000001 s Unix'));
test('unknown time never becomes epoch',()=>assert.equal(timestamp(null),'Unknown'));
test('UTC text keeps every nanosecond and reads back exactly',()=>{
  for(const [ns,text] of [['1700000000123456789','2023-11-14 22:13:20.123456789 UTC'],['0','1970-01-01 00:00:00 UTC'],['-1','1969-12-31 23:59:59.999999999 UTC']]){assert.equal(utcText(ns),text);assert.equal(utcNs(text),ns);}
  assert.equal(utcNs('2024-01-31'),'1706659200000000000');assert.equal(utcNs('2024-01-31T08:30Z'),'1706689800000000000');
  assert.equal(utcText(null),'Time unknown');
  for(const text of ['','soon','2024-02-30 00:00:00','2024-01-31 25:00:00','31.01.2024'])assert.throws(()=>utcNs(text),/YYYY-MM-DD/);
});
test('a device is an address with the Modbus port unless another one is given',()=>{
  for(const [text,address,port] of [[' 192.0.2.10 ','192.0.2.10',502],['192.0.2.10:1502','192.0.2.10',1502],['2001:DB8::1','2001:db8::1',502],['[2001:db8::1]:1502','2001:db8::1',1502],['[::1]','::1',502]])assert.deepEqual(serverEndpoint(text),{address,port});
  for(const text of ['','pump','192.0.2','192.0.2.10:','192.0.2.10:65536','192.0.2.10:x','502'])assert.throws(()=>serverEndpoint(text),/Enter a device/);
});
test('virtual rows remain bounded for a billion entries',()=>{const v=virtualRange(36000000,400,1000000000);assert.ok(v.end-v.start<30);assert.ok(v.start>900000);});
test('empty virtual table',()=>assert.deepEqual(virtualRange(0,400,0),{start:0,end:0,top:0,bottom:0}));
test('hex preserves bytes',()=>assert.deepEqual(bytes('00ff41'),[0,255,65]));
test('malformed hex fails',()=>assert.throws(()=>bytes('a')));
test('intervals are half-open',()=>{assert.equal(overlaps('0','5','5','9'),false);assert.equal(overlaps('0','6','5','9'),true);});
test('unattributed data has no synthetic packet identity',()=>assert.deepEqual(packetRefs({}),[]));
test('bounded previews remain marked',()=>assert.equal(shortValue('0123456789',3),'012…'));

function framingEvent(spans, entries) {
  const consumed = spans.at(-1).end;
  return {
    kind: 'protocol.message', stream_range: {start: '-900', end: '-888'},
    evidence: {byte_length: consumed, spans},
    data: {decoder_version: 'product-framing/3', consumed,
      field_ranges: entries.map(([name, start, end]) => ({name, start, end})),
      fields: Object.fromEntries(entries.map(([name, , , value]) => [name, value]))}
  };
}

test('product ranges use message offsets across reordered frames and repeated frame contributions', () => {
  const event = framingEvent([
    {frame: '9', packet_start: '54', start: '0', end: '2'},
    {frame: '8', packet_start: '99', start: '2', end: '6'},
    {frame: '6', packet_start: '54', start: '6', end: '9'},
    {frame: '8', packet_start: '54', start: '9', end: '12'}
  ], [
    ['other', '0', '2', 'X'], ['wide', '3', '11', '18446744073709551615'],
    ['bit', '3', '4', '1'], ['empty', '5', '5', ''], ['gap', '6', '9', '0']
  ]);
  for (const version of ['product-framing/2', 'product-framing/3']) {
    event.data.decoder_version = version;
    assert.deepEqual(productFields(event, '8', '103'), {
      whole: [[99, 103], [54, 57]],
      fields: [
        {name: 'wide', value: '18446744073709551615', ranges: [[100, 103], [54, 56]]},
        {name: 'bit', value: '1', ranges: [[100, 101]]}
      ],
      warnings: []
    });
    assert.deepEqual(productFields(event, '6', '57').fields[0].ranges, [[54, 57]]);
  }
  event.data.decoder_version = 'unknown/3';
  assert.equal(productFields(event, '8', '103'), null);
});

test('product mapping rejects malformed ranges, inherited properties and out-of-frame spans', () => {
  const event = framingEvent([{frame: '3', packet_start: '54', start: '0', end: '5'}], [
    ['empty', '1', '1', ''], ['negative', '-1', '2', '0'], ['overrun', '4', '6', '0'],
    ['inverted', '4', '1', '0'], ['missing', null, '3', '0'], ['fraction', '1.1', '2', '0']
  ]);
  event.data.field_ranges.push({name: 'constructor', start: '0', end: '1'});
  const result = productFields(event, '3', '59');
  assert.deepEqual(result.fields, []);
  assert.match(result.warnings[0], /invalid field/);
  assert.deepEqual(productFields(event, '3', '58').whole, []);
  event.evidence.spans[0].start = '1';
  assert.deepEqual(productFields(event, '3', '59').whole, []);
});

test('product previews disclose scan, item and intersection limits without partial fields', () => {
  const spans = Array.from({length: 65}, (_, i) => ({
    frame: '8', packet_start: String(i * 2), start: String(i), end: String(i + 1)
  }));
  for (const [end, shown, warning] of [['0', 0, /512/], ['1', 128, /128/], ['65', 31, /2,048/]]) {
    const entries = Array.from({length: 513}, (_, i) => ['f' + i, '0', end, '0']);
    const result = productFields(framingEvent(spans, entries), '8', '130');
    assert.equal(result.fields.length, shown);
    assert.match(result.warnings[0], warning);
    assert.ok(result.fields.every(f => f.ranges.length === Number(end)));
  }
  const many = Array.from({length: 1025}, (_, i) => ({
    frame: '8', packet_start: String(i), start: String(i), end: String(i + 1)
  }));
  const event = framingEvent(many, [['all', '0', '1025', '1']]);
  const omitted = productFields(event, '8', '1025');
  assert.deepEqual(omitted.fields, []);
  assert.deepEqual(omitted.whole, []);
  assert.match(omitted.warnings[0], /1,024/);
});
