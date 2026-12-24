#!/usr/bin/env node
// copyright © 2026 bkey inc. all rights reserved.

import { main } from './cli.js';

process.exitCode = await main(process.argv.slice(2));
