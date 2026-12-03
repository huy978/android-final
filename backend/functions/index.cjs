'use strict';
const { onCall, onRequest } = require('firebase-functions/v2/https');
const { initializeApp } = require('firebase-admin/app');
const { getFirestore } = require('firebase-admin/firestore');
const { getAuth } = require('firebase-admin/auth');
initializeApp();
const PROJECT = process.env.GCLOUD_PROJECT || process.env.GOOGLE_CLOUD_PROJECT || '';
const IS_DEMO = process.env.FUNCTIONS_EMULATOR === 'true' && PROJECT.startsWith('demo-');
module.exports = require('./bank-app.cjs')({
  db:getFirestore(), auth:getAuth(), PROJECT, IS_DEMO,
  OTP_KEY:IS_DEMO ? 'emulator-only-math-bank-no-production-otp-key' : process.env.BANK_OTP_HMAC_KEY,
  wrap:handler=>onCall({region:'us-central1',cors:false,maxInstances:3},handler), onRequest
});
