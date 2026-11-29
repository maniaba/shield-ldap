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
 * A directory contact to synchronize. A null address clears the stored contact.
 */
final readonly class LDAPContactEmail
{
    private const KEY = 'shield_ldap_contact_email';

    /**
     * @internal
     */
    public function __construct(public ?string $address)
    {
    }

    /**
     * Read the contact from the user's LDAP identity for the named connection.
     */
    public static function forUser(User $user, string $connectionId): ?string
    {
        if ($user->id === null) {
            return null;
        }

        $links = array_values(array_filter(
            $user->getIdentities(LDAPIdentityPersistence::TYPE),
            static fn (UserIdentity $identity): bool => $identity->name === $connectionId,
        ));
        $extra = count($links) === 1 ? $links[0]->extra : null;
        $email = self::decode($extra)->{self::KEY} ?? null;

        return is_string($email) ? $email : null;
    }

    /**
     * @param array<string, list<string>> $attributes
     *
     * @internal
     */
    public static function fromDirectory(LDAPConnection $connection, array $attributes): ?self
    {
        if ($connection->contactEmailAttribute === null) {
            return null;
        }

        $values = $attributes[strtolower($connection->contactEmailAttribute)] ?? [];
        $email  = count($values) === 1 ? trim($values[0], ' ') : '';

        return new self(strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : null);
    }

    /**
     * @internal
     */
    public function merge(?string $extra): ?string
    {
        $metadata = self::decode($extra);
        $key      = self::KEY;

        if ($metadata === null || (($metadata->{$key} ?? null) === $this->address && $this->address !== null)) {
            return $extra;
        }

        if ($this->address === null) {
            if (! property_exists($metadata, $key)) {
                return $extra;
            }

            unset($metadata->{$key});
            if (get_object_vars($metadata) === []) {
                return null;
            }
        } else {
            $metadata->{$key} = $this->address;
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
