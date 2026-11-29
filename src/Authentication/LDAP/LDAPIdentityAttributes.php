<?php

declare(strict_types=1);

/**
 * This file is part of Shield LDAP.
 *
 * Copyright (c) 2026 maniaba
 * SPDX-License-Identifier: MIT
 *
 * See the LICENSE file for the full copyright and license information.
 */

namespace Maniaba\ShieldLDAP\Authentication\LDAP;

use CodeIgniter\Shield\Entities\User;
use CodeIgniter\Shield\Entities\UserIdentity;
use stdClass;

/**
 * A snapshot of the configured single-valued attributes on an LDAP identity.
 */
final readonly class LDAPIdentityAttributes
{
    private const KEY = 'shield_ldap_identity_attributes';

    /**
     * @param array<string, string> $values
     *
     * @internal
     */
    public function __construct(public array $values)
    {
    }

    /**
     * Read a synchronized attribute by its configured key and connection ID.
     */
    public static function forUser(User $user, string $connectionId, string $key): ?string
    {
        if ($user->id === null) {
            return null;
        }

        $links = array_values(array_filter(
            $user->getIdentities(LDAPIdentityPersistence::TYPE),
            static fn (UserIdentity $identity): bool => $identity->name === $connectionId,
        ));
        $extra  = count($links) === 1 ? $links[0]->extra : null;
        $stored = self::decode($extra)->{self::KEY} ?? null;
        $value  = $stored instanceof stdClass ? $stored->{$key} ?? null : null;

        if (is_string($value)) {
            return $value;
        }

        if (! $value instanceof stdClass || ! is_string($value->base64 ?? null)) {
            return null;
        }

        $decoded = base64_decode($value->base64, true);

        return $decoded === false ? null : $decoded;
    }

    /**
     * @param array<string, list<string>> $attributes
     *
     * @internal
     */
    public static function fromDirectory(LDAPConnection $connection, array $attributes): ?self
    {
        if ($connection->identityAttributes === []) {
            return null;
        }

        $snapshot = [];

        foreach ($connection->identityAttributes as $key => $attribute) {
            $values = $attributes[strtolower($attribute)] ?? [];
            if (count($values) === 1) {
                $snapshot[$key] = $values[0];
            }
        }

        return new self($snapshot);
    }

    /**
     * @internal
     */
    public function merge(?string $extra): ?string
    {
        $metadata = self::decode($extra);
        $key      = self::KEY;

        if ($metadata === null) {
            return $extra;
        }

        if ($this->values === []) {
            if (! property_exists($metadata, $key)) {
                return $extra;
            }

            unset($metadata->{$key});
            if (get_object_vars($metadata) === []) {
                return null;
            }
        } else {
            $values = array_map(
                static fn (string $value): array|string => mb_check_encoding($value, 'UTF-8') ? $value : ['base64' => base64_encode($value)],
                $this->values,
            );
            ksort($values, SORT_STRING);
            $metadata->{$key} = (object) $values;
        }

        $encoded = json_encode($metadata, JSON_PRESERVE_ZERO_FRACTION);

        return $encoded === false ? $extra : $encoded;
    }

    private static function decode(?string $extra): ?stdClass
    {
        $metadata = $extra === null || $extra === '' ? new stdClass() : json_decode($extra);

        return $metadata instanceof stdClass ? $metadata : null;
    }
}
