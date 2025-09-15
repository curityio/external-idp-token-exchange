/*
 *  Copyright 2025 Curity AB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package io.curity.identityserver.plugins.external.idp.helper;

import se.curity.identityserver.sdk.Nullable;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

public final class ScopeDownscoper
{
    public static final class Result {
        private final LinkedHashSet<String> effectiveScopes;
        private final String scopeString;

        Result(LinkedHashSet<String> effectiveScopes, String scopeString) {
            this.effectiveScopes = effectiveScopes;
            this.scopeString = scopeString;
        }
        public LinkedHashSet<String> effectiveScopes() { return effectiveScopes; }
        public String scopeString() { return scopeString; }
        public boolean isEmpty() { return effectiveScopes.isEmpty(); }
    }

    public static Result downscope(@Nullable Collection<String> externalScopes,
                                   @Nullable Collection<String> clientAllowedScopes,
                                   @Nullable String requestedScopeParam)
    {
        var external = new LinkedHashSet<>(Optional.ofNullable(externalScopes).orElseGet(List::of));
        var allowed = new LinkedHashSet<>(Optional.ofNullable(clientAllowedScopes).orElseGet(List::of));
        var requested = splitScopes(requestedScopeParam);

        var effective = new LinkedHashSet<>(external);
        effective.retainAll(allowed);

        if (!requested.isEmpty()) {
            effective.retainAll(requested);
        }

        return new Result(effective, String.join(" ", effective));
    }

    private static LinkedHashSet<String> splitScopes(@Nullable String scopeString) {
        var out = new LinkedHashSet<String>();
        if (scopeString == null) return out;
        for (String s : scopeString.trim().split("\\s+")) {
            if (!s.isBlank()) out.add(s);
        }
        return out;
    }

    private ScopeDownscoper() {}
}
