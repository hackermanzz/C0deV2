// Put the models of one connected account into its group of each review model list.
export function setModels(provider, models) {
    for (const group of document.querySelectorAll('select[name="review_provider"] optgroup[data-provider="' + provider + '"]')) {
        const options = models.map(({id, label, model}) => new Option(label + " \u00b7 " + model, id));
        if (!options.length) {
            const setup = new Option("Setup required", provider);
            setup.disabled = true;
            options.push(setup);
        }
        // The option a user has selected stays; the server rejects a model that is no longer available.
        const selected = Array.from(group.children).find(option => option.selected);
        if (selected && !models.some(({id}) => id === selected.value)) options.push(selected);
        const key = list => Array.from(list, option => option.value + option.text).join("\n");
        if (key(options) === key(group.children)) continue;
        const select = group.closest("select");
        const value = select.value;
        group.replaceChildren(...options);
        select.value = value;
    }
}
