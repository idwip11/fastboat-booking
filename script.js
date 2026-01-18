// Basic Script for Interactions

document.addEventListener('DOMContentLoaded', () => {
    // Select elements
    const searchForm = document.querySelector('.search-widget');
    const originSelect = document.getElementById('origin');
    const destinationSelect = document.getElementById('destination');
    const dateInput = document.getElementById('date');
    const passengersInput = document.getElementById('passengers');

    // Set default date to today
    if (dateInput) {
        const today = new Date().toISOString().split('T')[0];
        dateInput.value = today;
        dateInput.min = today; 
    }

    // Handle Search Submission
    if (searchForm) {
        searchForm.addEventListener('submit', (e) => {
            e.preventDefault();

            // Simple validation
            if (!originSelect.value || !destinationSelect.value) {
                alert('Mohon pilih Asal dan Tujuan');
                return;
            }

            if (originSelect.value === destinationSelect.value) {
                alert('Asal dan Tujuan tidak boleh sama');
                return;
            }

            // Simulate loading state
            const btn = searchForm.querySelector('.btn-search');
            const originalText = btn.innerHTML;
            btn.innerHTML = `<i class="fas fa-spinner fa-spin"></i> Mencari...`;
            btn.disabled = true;

            // Store search params in URL (mock navigation)
            const params = new URLSearchParams({
                from: originSelect.value,
                to: destinationSelect.value,
                date: dateInput.value,
                pax: passengersInput.value
            });

            setTimeout(() => {
                // Navigate to schedule page with params
                window.location.href = `schedule.html?${params.toString()}`;
            }, 800);
        });
    }

    // Interactive UI: Prevent selecting same origin/destination
    [originSelect, destinationSelect].forEach(select => {
        if (!select) return;
        select.addEventListener('change', () => {
             // Logic to disable matching option in other select could go here.
             // Keeping it simple for now.
        });
    });
});
