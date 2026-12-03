//! Test fixtures

/// `getrawtransaction d0098241…bedfa 2` for a transaction in block 900000, in
/// the shape Bitcoin Core returns it (two taproot inputs, one of them a script
/// path spend, a P2PKH and a taproot output).
pub const GETRAWTRANSACTION_VERBOSITY_2: &str = r#"{
  "in_active_chain": true,
  "txid": "d0098241a6c192cb734949e42edb389545d41ab8845a4c5b75d38cb1959bedfa",
  "hash": "1cc439606a7f85e1733ddacbaa2f991d0ee2e4209e7933d903e96f4863a46640",
  "version": 2,
  "size": 473,
  "vsize": 245,
  "weight": 980,
  "locktime": 0,
  "vin": [
    {
      "txid": "0cb8b507447f971318d3ad4dac0060aba1e4b8a431d8fe4d624d597a2c5b19b7",
      "vout": 0,
      "scriptSig": {
        "asm": "",
        "hex": ""
      },
      "txinwitness": [
        "6c7a6e359fbb860afe0f623e311f6f8bae7cfa449f46fad06453950d9f79211a23366829e6a6c7a81c8c50dcf6e67aa94da2141a98a22875c1d6b577102b8c96",
        "20e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3aac064579ffea8701750063036f7264010118746578742f706c61696e3b636861727365743d7574662d3800397b2270223a226272632d3230222c226f70223a227472616e73666572222c227469636b223a2274726163222c22616d74223a2231303030227d68",
        "c1a9856866d6fd6d52e378b6de3bc6a8b63d1d3e5953169272d8eac9068cf13789"
      ],
      "prevout": {
        "generated": false,
        "height": 899999,
        "value": 0.00000546,
        "scriptPubKey": {
          "asm": "1 7cb6cb640b82025e1283b4a83d634e47513abfdad5d2c289eb679efef5d9170a",
          "hex": "51207cb6cb640b82025e1283b4a83d634e47513abfdad5d2c289eb679efef5d9170a",
          "address": "bc1p0jmvkeqtsgp9uy5rkj5r6c6wgagn40766hfv9z0tv700aawezu9qafqrtx",
          "type": "witness_v1_taproot"
        }
      },
      "sequence": 0
    },
    {
      "txid": "d01e142698136ccc3e650bbf7ddb198cd60f8910ef7f4115ed278b79cc1b729d",
      "vout": 1,
      "scriptSig": {
        "asm": "",
        "hex": ""
      },
      "txinwitness": [
        "a9bf30bf409f55f8d73af909caf6688309b690de1b3cdb356fde09f765b44a257531b2bd6d91d9e6992e16a2e6a0a7f7750dd792916ccec6f28743331f4f7e79"
      ],
      "prevout": {
        "generated": false,
        "height": 899994,
        "value": 0.02200692,
        "scriptPubKey": {
          "asm": "1 e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3a",
          "hex": "5120e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3a",
          "address": "bc1parapxed82turc2hj99wgdxf0hz96s240200dnw0zx30f8t9vmgaql98ha0",
          "type": "witness_v1_taproot"
        }
      },
      "sequence": 0
    }
  ],
  "vout": [
    {
      "value": 0.00000546,
      "n": 0,
      "scriptPubKey": {
        "asm": "OP_DUP OP_HASH160 39afaaec0d713a074b3cecb00b4dcf9e5d80833d OP_EQUALVERIFY OP_CHECKSIG",
        "hex": "76a91439afaaec0d713a074b3cecb00b4dcf9e5d80833d88ac",
        "address": "16G1xYBbiNG78LSuZdMqp6tux5xvVp9Wxh",
        "type": "pubkeyhash"
      }
    },
    {
      "value": 0.02198133,
      "n": 1,
      "scriptPubKey": {
        "asm": "1 e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3a",
        "hex": "5120e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3a",
        "address": "bc1parapxed82turc2hj99wgdxf0hz96s240200dnw0zx30f8t9vmgaql98ha0",
        "type": "witness_v1_taproot"
      }
    }
  ],
  "fee": 0.00002559,
  "hex": "02000000000102b7195b2c7a594d624dfed831a4b8e4a1ab6000ac4dadd31813977f4407b5b80c0000000000000000009d721bcc798b27ed15417fef10890fd68c19db7dbf0b653ecc6c139826141ed00100000000000000000222020000000000001976a91439afaaec0d713a074b3cecb00b4dcf9e5d80833d88ac758a210000000000225120e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3a03406c7a6e359fbb860afe0f623e311f6f8bae7cfa449f46fad06453950d9f79211a23366829e6a6c7a81c8c50dcf6e67aa94da2141a98a22875c1d6b577102b8c968720e8fa1365a752f83c2af2295c86992fb88ba82aaf53ded9b9e2345e93acacda3aac064579ffea8701750063036f7264010118746578742f706c61696e3b636861727365743d7574662d3800397b2270223a226272632d3230222c226f70223a227472616e73666572222c227469636b223a2274726163222c22616d74223a2231303030227d6821c1a9856866d6fd6d52e378b6de3bc6a8b63d1d3e5953169272d8eac9068cf137890140a9bf30bf409f55f8d73af909caf6688309b690de1b3cdb356fde09f765b44a257531b2bd6d91d9e6992e16a2e6a0a7f7750dd792916ccec6f28743331f4f7e7900000000",
  "blockhash": "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a",
  "confirmations": 78661,
  "time": 1749188499,
  "blocktime": 1749188499
}"#;
