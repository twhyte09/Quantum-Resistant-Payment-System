import { describe, it, expect, beforeEach } from 'vitest';
import { Clarinet, Tx, Chain, Account, types } from '@hirosystems/clarinet-js';

describe('Quantum-Resistant Payment System', () => {
  let chain;
  let accounts;
  let deployer;
  let sender;
  let recipient;
  let signer1;
  let signer2;
  let signer3;

  beforeEach(() => {
    const clarinet = new Clarinet();
    chain = clarinet.createEmptyChain();
    accounts = clarinet.getAccounts();
    
    deployer = accounts.get('deployer');
    sender = accounts.get('wallet_1');
    recipient = accounts.get('wallet_2');
    signer1 = accounts.get('wallet_3');
    signer2 = accounts.get('wallet_4');
    signer3 = accounts.get('wallet_5');
  });

  describe('Authorization Management', () => {
    it('should add authorized signer successfully', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'add-authorized-signer',
          [types.principal(signer1.address)],
          deployer.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(ok true)');

      // Verify signer is authorized
      const authCheck = chain.callReadOnlyFn(
        'quantum-payment',
        'is-authorized-signer',
        [types.principal(signer1.address)],
        deployer.address
      );
      
      expect(authCheck.result).toBe('true');
    });

    it('should reject unauthorized signer addition', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'add-authorized-signer',
          [types.principal(signer1.address)],
          sender.address // Not contract owner
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u100)'); // ERR-UNAUTHORIZED
    });
  });

  describe('Payment Creation', () => {
    beforeEach(() => {
      // Add authorized signers
      chain.mineBlock([
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer1.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer2.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer3.address)], deployer.address)
      ]);
    });

    it('should create payment with valid parameters', () => {
      const amount = 1000;
      const commitmentHash = '0x' + 'a'.repeat(64); // 32-byte hash
      const requiredSigs = 3;
      const nonce = 0;

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'create-payment',
          [
            types.principal(recipient.address),
            types.uint(amount),
            types.buff(Buffer.from(commitmentHash.slice(2), 'hex')),
            types.uint(requiredSigs),
            types.uint(nonce)
          ],
          sender.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(ok u1)'); // First payment ID

      // Verify payment was created
      const payment = chain.callReadOnlyFn(
        'quantum-payment',
        'get-payment',
        [types.uint(1)],
        sender.address
      );

      expect(payment.result).toContain('sender:');
      expect(payment.result).toContain(sender.address);
    });

    it('should reject payment with insufficient required signatures', () => {
      const amount = 1000;
      const commitmentHash = '0x' + 'a'.repeat(64);
      const requiredSigs = 2; // Below minimum of 3
      const nonce = 0;

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'create-payment',
          [
            types.principal(recipient.address),
            types.uint(amount),
            types.buff(Buffer.from(commitmentHash.slice(2), 'hex')),
            types.uint(requiredSigs),
            types.uint(nonce)
          ],
          sender.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u105)'); // ERR-INSUFFICIENT-SIGNERS
    });

    it('should reject payment with invalid nonce', () => {
      const amount = 1000;
      const commitmentHash = '0x' + 'a'.repeat(64);
      const requiredSigs = 3;
      const nonce = 5; // Wrong nonce (should be 0 for first payment)

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'create-payment',
          [
            types.principal(recipient.address),
            types.uint(amount),
            types.buff(Buffer.from(commitmentHash.slice(2), 'hex')),
            types.uint(requiredSigs),
            types.uint(nonce)
          ],
          sender.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u106)'); // ERR-INVALID-NONCE
    });
  });

  describe('Multi-Signature Process', () => {
    let paymentId;

    beforeEach(() => {
      // Setup signers and create payment
      chain.mineBlock([
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer1.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer2.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer3.address)], deployer.address)
      ]);

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'create-payment',
          [
            types.principal(recipient.address),
            types.uint(1000),
            types.buff(Buffer.from('a'.repeat(64), 'hex')),
            types.uint(3),
            types.uint(0)
          ],
          sender.address
        )
      ]);

      paymentId = 1;
    });

    it('should add signatures from authorized signers', () => {
      const signatureHash = '0x' + 'b'.repeat(64);

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'add-payment-signature',
          [
            types.uint(paymentId),
            types.buff(Buffer.from(signatureHash.slice(2), 'hex'))
          ],
          signer1.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(ok true)');

      // Verify signature was added
      const signature = chain.callReadOnlyFn(
        'quantum-payment',
        'get-payment-signature',
        [types.uint(paymentId), types.principal(signer1.address)],
        signer1.address
      );

      expect(signature.result).toContain('signature-hash:');
    });

    it('should reject signatures from unauthorized signers', () => {
      const signatureHash = '0x' + 'b'.repeat(64);

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'add-payment-signature',
          [
            types.uint(paymentId),
            types.buff(Buffer.from(signatureHash.slice(2), 'hex'))
          ],
          sender.address // Not an authorized signer
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u100)'); // ERR-UNAUTHORIZED
    });
  });

  describe('Payment Claims', () => {
    let paymentId;
    const secret = Buffer.from('secret123'.padEnd(32, '0'), 'utf8');

    beforeEach(() => {
      // Setup complete payment flow
      chain.mineBlock([
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer1.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer2.address)], deployer.address),
        Tx.contractCall('quantum-payment', 'add-authorized-signer', [types.principal(signer3.address)], deployer.address)
      ]);

      // Create payment
      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'create-payment',
          [
            types.principal(recipient.address),
            types.uint(1000),
            types.buff(Buffer.from('a'.repeat(64), 'hex')), // Simplified commitment
            types.uint(3),
            types.uint(0)
          ],
          sender.address
        )
      ]);

      paymentId = 1;

      // Add required signatures
      const signatureHash = Buffer.from('b'.repeat(64), 'hex');
      chain.mineBlock([
        Tx.contractCall('quantum-payment', 'add-payment-signature', [types.uint(paymentId), types.buff(signatureHash)], signer1.address),
        Tx.contractCall('quantum-payment', 'add-payment-signature', [types.uint(paymentId), types.buff(signatureHash)], signer2.address),
        Tx.contractCall('quantum-payment', 'add-payment-signature', [types.uint(paymentId), types.buff(signatureHash)], signer3.address)
      ]);
    });

    it('should reject claim with wrong secret', () => {
      const wrongSecret = Buffer.from('wrong'.padEnd(32, '0'), 'utf8');

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'claim-payment',
          [
            types.uint(paymentId),
            types.buff(wrongSecret)
          ],
          recipient.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u104)'); // ERR-INVALID-COMMITMENT
    });

    it('should reject claim from wrong recipient', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'claim-payment',
          [
            types.uint(paymentId),
            types.buff(secret)
          ],
          sender.address // Wrong recipient
        )
      ]);

      expect(block.receipts[0].result).toBe('(err u100)'); // ERR-UNAUTHORIZED
    });
  });

  describe('Administrative Functions', () => {
    it('should update minimum signatures', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'set-min-signatures',
          [types.uint(5)],
          deployer.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(ok true)');

      // Verify update
      const minSigs = chain.callReadOnlyFn(
        'quantum-payment',
        'get-min-signatures',
        [],
        deployer.address
      );

      expect(minSigs.result).toBe('u5');
    });

    it('should update expiry window', () => {
      const newWindow = 172800; // 48 hours

      const block = chain.mineBlock([
        Tx.contractCall(
          'quantum-payment',
          'set-expiry-window',
          [types.uint(newWindow)],
          deployer.address
        )
      ]);

      expect(block.receipts[0].result).toBe('(ok true)');
    });
  });

  describe('Read-Only Functions', () => {
    it('should return current timestamp', () => {
      const timestamp = chain.callReadOnlyFn(
        'quantum-payment',
        'get-current-time',
        [],
        deployer.address
      );

      expect(timestamp.result).toMatch(/^u\d+$/); // Should be a uint
    });

    it('should return payment count', () => {
      const count = chain.callReadOnlyFn(
        'quantum-payment',
        'get-payment-count',
        [],
        deployer.address
      );

      expect(count.result).toBe('u0'); // No payments created yet
    });
  });
});