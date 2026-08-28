package io.github.klaus10.logmask;

import com.fasterxml.jackson.core.JsonStreamContext;
import net.logstash.logback.mask.FieldMasker;
import net.logstash.logback.mask.FieldNameBasedFieldMasker;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Masks any field whose name is in {@link MaskingPatterns#COMMON_SENSITIVE_FIELD_NAMES},
 * at any depth.
 *
 * <p>Register with {@code <fieldMasker class="io.github.klaus10.logmask.SensitiveFieldNameMasker"/>}.
 *
 * <p>This is the mechanism to prefer. It has no false positives - a field is masked
 * because of its name, not because a pattern guessed at its contents - and the upstream
 * documentation is explicit that identifying data by path costs considerably less than
 * matching it by value.
 *
 * <p>It also catches what no pattern can. {@code hunter2} has no structure whatsoever;
 * nothing in {@link MaskingPatterns} will ever match it. Its field name is the only thing
 * that saves it.
 */
public class SensitiveFieldNameMasker implements FieldMasker {

    private final FieldMasker delegate;

    public SensitiveFieldNameMasker() {
        this(MaskingPatterns.COMMON_SENSITIVE_FIELD_NAMES, "[REDACTED]");
    }

    public SensitiveFieldNameMasker(Iterable<String> fieldNames, String mask) {
        Set<String> names = new LinkedHashSet<>();
        fieldNames.forEach(names::add);
        this.delegate = new FieldNameBasedFieldMasker(names, mask);
    }

    @Override
    public Object mask(JsonStreamContext context) {
        return delegate.mask(context);
    }
}
